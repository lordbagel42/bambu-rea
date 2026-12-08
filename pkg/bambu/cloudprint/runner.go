package cloudprint

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// ErrNoHelper is returned when the bambu-print executable is not installed.
var ErrNoHelper = errors.New("bambu-print helper is not installed")

// PrintError is the failure the helper reported in its final result: the
// plugin's return code, the stage it reached, and its message. Code is an
// HTTP-like status when the helper knows one (401, 403, 404).
type PrintError struct {
	RC      int
	Code    int
	Stage   string
	Message string
}

func (e *PrintError) Error() string {
	return fmt.Sprintf("cloud print failed at %s (rc=%d code=%d): %s", e.Stage, e.RC, e.Code, e.Message)
}

// Options configure one bambu-print child process invocation.
type Options struct {
	// Helper is the bambu-print executable; empty looks it up on PATH.
	Helper string
	// Lib is the libbambu_networking.so path handed to the helper via
	// BAMBU_NETWORKING_LIB; empty leaves the helper's own default.
	Lib string
	// Timeout bounds the entire upload + cloud print dispatch; zero means 3 min.
	Timeout time.Duration
	// OnEvent receives stage/progress events emitted by the helper; may be nil.
	OnEvent func(Event)
	// Log receives the helper's stderr lines; nil discards them.
	Log func(line string)
}

// Available reports whether the bambu-print helper binary can be resolved.
func Available(helper string) bool {
	if helper == "" {
		helper = "bambu-print"
	}
	_, err := exec.LookPath(helper)
	return err == nil
}

// BuildHelperInput normalizes req into the stdin payload expected by bambu-print.
func BuildHelperInput(req Request) (HelperInput, error) {
	if strings.TrimSpace(req.Serial) == "" {
		return HelperInput{}, errors.New("cloudprint: serial is required")
	}
	if strings.TrimSpace(req.FilePath) == "" {
		return HelperInput{}, errors.New("cloudprint: file_path is required")
	}
	userEnv, err := req.User.ChangeUserEnvelope()
	if err != nil {
		return HelperInput{}, err
	}
	country := strings.ToUpper(strings.TrimSpace(req.Country))
	if country == "" {
		country = "US"
	}
	cfgPath := req.ConfigPath
	if cfgPath == "" {
		cfgPath = req.FilePath
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = strings.TrimSpace(req.TaskName)
	}
	if title == "" {
		title = "Orca Cloud Print"
	}
	taskName := strings.TrimSpace(req.TaskName)
	if taskName == "" {
		taskName = title
	}
	plateIdx := req.PlateIndex
	if plateIdx <= 0 {
		plateIdx = 1
	}
	bedType := strings.TrimSpace(req.BedType)
	if bedType == "" {
		bedType = "auto"
	}
	amsMap, amsMap2 := BuildAMSMapping(req.UseAMS, req.AMSMapping)
	if strings.TrimSpace(req.AMSMappingJSON) != "" {
		amsMap = strings.TrimSpace(req.AMSMappingJSON)
	}
	if strings.TrimSpace(req.AMSMapping2JSON) != "" {
		amsMap2 = strings.TrimSpace(req.AMSMapping2JSON)
	}
	autoBed := 0
	if req.AutoBedLeveling != nil {
		autoBed = *req.AutoBedLeveling
	} else if req.BedLeveling {
		autoBed = 1
	}
	autoFlow := 0
	if req.AutoFlowCali != nil {
		autoFlow = *req.AutoFlowCali
	} else if req.FlowCali {
		autoFlow = 1
	}
	autoOffset := 0
	if req.AutoOffsetCali != nil {
		autoOffset = *req.AutoOffsetCali
	}

	return HelperInput{
		UserInfoJSON:         userEnv,
		Country:              country,
		ClientVersion:        PluginVersion,
		Serial:               strings.TrimSpace(req.Serial),
		FilePath:             req.FilePath,
		ConfigPath:           cfgPath,
		ProjectName:          title,
		TaskName:             taskName,
		PlateIndex:           plateIdx,
		BedType:              bedType,
		UseAMS:               req.UseAMS,
		AMSMapping:           amsMap,
		AMSMapping2:          amsMap2,
		AMSMappingInfo:       strings.TrimSpace(req.AMSDetailJSON),
		NozzlesInfo:          strings.TrimSpace(req.NozzlesInfoJSON),
		NozzleMapping:        strings.TrimSpace(req.NozzleMapJSON),
		BedLeveling:          req.BedLeveling,
		FlowCali:             req.FlowCali,
		VibrationCali:        req.VibrationCali,
		LayerInspect:         req.LayerInspect,
		RecordTimelapse:      req.Timelapse,
		TimelapseUseInternal: req.TimelapseUseInternal,
		AutoBedLeveling:      autoBed,
		AutoFlowCali:         autoFlow,
		AutoOffsetCali:       autoOffset,
		ConnectTimeoutMs:     req.ConnectTimeoutMs,
		CertSettleMs:         req.CertSettleMs,
		PrintTimeoutMs:       req.PrintTimeoutMs,
	}, nil
}

// Run executes one cloud print job via the bambu-print helper subprocess.
func Run(ctx context.Context, req Request, o Options) (*Result, error) {
	helper := o.Helper
	if helper == "" {
		helper = "bambu-print"
	}
	path, err := exec.LookPath(helper)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoHelper, err)
	}
	input, err := BuildHelperInput(req)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	payload = append(payload, '\n')

	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, path)
	cmd.Env = helperEnv(o.Lib)
	cmd.Dir = os.TempDir()
	cmd.Stdin = bytes.NewReader(payload)

	outR, outW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		outR.Close()
		outW.Close()
		return nil, err
	}
	cmd.Stdout, cmd.Stderr = outW, errW
	if err := cmd.Start(); err != nil {
		outR.Close()
		outW.Close()
		errR.Close()
		errW.Close()
		return nil, fmt.Errorf("start %s: %w", path, err)
	}
	outW.Close()
	errW.Close()

	var errBuf strings.Builder
	var errMu sync.Mutex
	var stderrWG sync.WaitGroup
	stderrWG.Add(1)
	go func() {
		defer stderrWG.Done()
		defer errR.Close()
		sc := bufio.NewScanner(errR)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			line := sc.Text()
			errMu.Lock()
			if errBuf.Len() < 4096 {
				errBuf.WriteString(line)
				errBuf.WriteByte('\n')
			}
			errMu.Unlock()
			if o.Log != nil {
				o.Log(line)
			}
		}
	}()

	var finalEvent *Event
	var lastJobInfo json.RawMessage
	sc := bufio.NewScanner(outR)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev Event
		if json.Unmarshal(line, &ev) != nil {
			continue
		}
		if len(ev.JobInfo) > 0 && string(ev.JobInfo) != "null" {
			lastJobInfo = append(json.RawMessage(nil), ev.JobInfo...)
		}
		if o.OnEvent != nil {
			o.OnEvent(ev)
		}
		if ev.Type == "result" {
			copyEv := ev
			finalEvent = &copyEv
		}
	}
	scanErr := sc.Err()
	outR.Close()

	waitErr := cmd.Wait()
	stderrWG.Wait()

	if runCtx.Err() != nil {
		return nil, fmt.Errorf("cloud print timed out or canceled: %w", runCtx.Err())
	}

	errMu.Lock()
	stderrTail := strings.TrimSpace(errBuf.String())
	errMu.Unlock()

	if finalEvent != nil && finalEvent.OK {
		jobInfo := finalEvent.JobInfo
		if len(jobInfo) == 0 {
			jobInfo = lastJobInfo
		}
		taskID, jobID, projectID, profileID := extractJobIDs(jobInfo)
		return &Result{
			Serial:        input.Serial,
			TaskID:        taskID,
			JobID:         jobID,
			ProjectID:     projectID,
			ProfileID:     profileID,
			PluginVersion: finalEvent.PluginVersion,
			JobInfo:       jobInfo,
			Result:        "success",
		}, nil
	}

	if finalEvent != nil && finalEvent.Error != "" {
		return nil, &PrintError{RC: finalEvent.RC, Code: finalEvent.Code, Stage: finalEvent.StageName, Message: finalEvent.Error}
	}
	if scanErr != nil && !errors.Is(scanErr, io.EOF) {
		return nil, fmt.Errorf("read bambu-print output: %w", scanErr)
	}
	if waitErr != nil {
		if stderrTail != "" {
			return nil, fmt.Errorf("bambu-print exited (%v): %s", waitErr, lastErrorLine(stderrTail))
		}
		return nil, fmt.Errorf("bambu-print exited: %w", waitErr)
	}
	return nil, errors.New("bambu-print exited without a result")
}

func lastErrorLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" {
			if len(l) > 300 {
				return l[:300]
			}
			return l
		}
	}
	return ""
}

// helperEnv passes only loader and temp-directory variables so the API's own
// secrets (data key, API keys, DB paths) never reach the closed plugin.
func helperEnv(lib string) []string {
	env := []string{}
	for _, k := range []string{"PATH", "HOME", "TMPDIR", "LD_LIBRARY_PATH", "BAMBU_NETWORKING_LIB", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	if lib != "" {
		env = append(env, "BAMBU_NETWORKING_LIB="+lib)
	}
	return env
}
