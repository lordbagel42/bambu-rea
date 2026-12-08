package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/lordbagel42/bambu-rea/pkg/bambu/cloudprint"
)

const maxCloudPrintUploadBytes = 64 << 20 // 64 MiB

type cloudPrintOptions struct {
	FileName             string `json:"fileName"`
	Title                string `json:"title"`
	TaskName             string `json:"taskName"`
	PlateIndex           int    `json:"plateIndex"`
	BedType              string `json:"bedType"`
	UseAMS               *bool  `json:"useAms"`
	AMSMapping           []int  `json:"amsMapping"`
	AMSMappingJSON       string `json:"amsMappingJson"`
	AMSMapping2JSON      string `json:"amsMapping2Json"`
	AMSDetailJSON        string `json:"amsDetailJson"`
	NozzlesInfoJSON      string `json:"nozzlesInfoJson"`
	NozzleMapJSON        string `json:"nozzleMappingJson"`
	BedLeveling          *bool  `json:"bedLeveling"`
	FlowCali             *bool  `json:"flowCali"`
	VibrationCali        *bool  `json:"vibrationCali"`
	LayerInspect         *bool  `json:"layerInspect"`
	Timelapse            *bool  `json:"timelapse"`
	TimelapseUseInternal *bool  `json:"timelapseUseInternal"`
	AutoBedLeveling      *int   `json:"autoBedLeveling"`
	AutoFlowCali         *int   `json:"autoFlowCali"`
	AutoOffsetCali       *int   `json:"autoOffsetCali"`
}

func (s *Server) cloudPrintAvailable() bool {
	return cloudprint.Available(s.cfg.PrintHelper)
}

func (s *Server) handleCloudPrint(w http.ResponseWriter, r *http.Request, sess *principal) {
	if !s.cloudPrintAvailable() {
		writeErr(w, http.StatusNotImplemented, "cloud print is not configured on this server (bambu-print helper not installed)")
		return
	}
	sn := strings.TrimSpace(r.PathValue("sn"))
	if sn == "" {
		writeErr(w, http.StatusBadRequest, "printer serial is required")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxCloudPrintUploadBytes+(2<<20))
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, "expected multipart/form-data with a 'file' (.gcode.3mf) part: "+err.Error())
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()

	f, fh, err := r.FormFile("file")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "missing multipart 'file' (.gcode.3mf): "+err.Error())
		return
	}
	defer f.Close()

	var opts cloudPrintOptions
	if rawOpts := strings.TrimSpace(r.FormValue("options")); rawOpts != "" {
		if err := json.Unmarshal([]byte(rawOpts), &opts); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid options JSON: "+err.Error())
			return
		}
	}
	applyFormOverrides(r, &opts)

	baseName := sanitizeUploadFilename(opts.FileName, fh.Filename)
	tmpDir, err := os.MkdirTemp("", "bambu-cloudprint-*")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "create temp dir: "+err.Error())
		return
	}
	defer os.RemoveAll(tmpDir)

	filePath := filepath.Join(tmpDir, baseName)
	dst, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "create temp 3mf: "+err.Error())
		return
	}
	written, copyErr := io.Copy(dst, io.LimitReader(f, maxCloudPrintUploadBytes+1))
	closeErr := dst.Close()
	if copyErr != nil {
		writeErr(w, http.StatusBadRequest, "read uploaded 3mf: "+copyErr.Error())
		return
	}
	if closeErr != nil {
		writeErr(w, http.StatusInternalServerError, "write temp 3mf: "+closeErr.Error())
		return
	}
	if written == 0 {
		writeErr(w, http.StatusBadRequest, "uploaded .3mf file is empty")
		return
	}
	if written > maxCloudPrintUploadBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("uploaded .3mf exceeds %d MiB limit", maxCloudPrintUploadBytes>>20))
		return
	}

	res, err := s.startCloudPrint(r.Context(), sess, sn, filePath, baseName, opts)
	if err != nil {
		status, body := cloudPrintFailure(err)
		writeJSON(w, status, body)
		return
	}

	writeJSON(w, http.StatusOK, obj(
		"ok", true,
		"serial", res.Serial,
		"taskId", res.TaskID,
		"jobId", res.JobID,
		"projectId", res.ProjectID,
		"profileId", res.ProfileID,
		"pluginVersion", res.PluginVersion,
		"result", res.Result,
	))
}

// startCloudPrint runs Bambu Studio's network plugin to upload the sliced
// archive at filePath and submit a Studio-signed cloud print task. REST and
// MCP share it.
func (s *Server) startCloudPrint(ctx context.Context, sess *principal, sn, filePath, baseName string, opts cloudPrintOptions) (*cloudprint.Result, error) {
	// Resolve user identity for Studio's change_user envelope.
	user := cloudprint.UserSession{
		Token: sess.token,
		UID:   sess.userID,
	}
	if sess.account != nil && sess.account.Email != "" {
		user.Account = sess.account.Email
	}
	if me, err := sess.cloud.GetUserServiceMyProfile(ctx, nil); err == nil {
		if me.Uid != nil && user.UID == "" {
			user.UID = fmt.Sprint(*me.Uid)
		}
		if me.Name != "" {
			user.Name = me.Name
		}
		if me.Account != "" {
			user.Account = me.Account
		}
		if me.Avatar != "" {
			user.Avatar = me.Avatar
		}
	}
	if user.UID == "" {
		return nil, &cloudprint.PrintError{Stage: "login", Code: http.StatusUnauthorized, Message: "could not resolve Bambu account uid for session"}
	}

	country := "US"
	if strings.EqualFold(s.cfg.Region.Name, "china") {
		country = "CN"
	}

	title := strings.TrimSpace(opts.Title)
	if title == "" {
		title = strings.TrimSuffix(strings.TrimSuffix(baseName, ".gcode.3mf"), ".3mf")
	}
	if title == "" {
		title = "Orca Cloud Print"
	}

	req := cloudprint.Request{
		Serial:               sn,
		Country:              country,
		User:                 user,
		FilePath:             filePath,
		Title:                title,
		TaskName:             strings.TrimSpace(opts.TaskName),
		PlateIndex:           opts.PlateIndex,
		BedType:              opts.BedType,
		UseAMS:               boolOrDefault(opts.UseAMS, len(opts.AMSMapping) > 0),
		AMSMapping:           opts.AMSMapping,
		AMSMappingJSON:       opts.AMSMappingJSON,
		AMSMapping2JSON:      opts.AMSMapping2JSON,
		AMSDetailJSON:        opts.AMSDetailJSON,
		NozzlesInfoJSON:      opts.NozzlesInfoJSON,
		NozzleMapJSON:        opts.NozzleMapJSON,
		BedLeveling:          boolOrDefault(opts.BedLeveling, true),
		FlowCali:             boolOrDefault(opts.FlowCali, true),
		VibrationCali:        boolOrDefault(opts.VibrationCali, false),
		LayerInspect:         boolOrDefault(opts.LayerInspect, false),
		Timelapse:            boolOrDefault(opts.Timelapse, false),
		TimelapseUseInternal: boolOrDefault(opts.TimelapseUseInternal, false),
		AutoBedLeveling:      opts.AutoBedLeveling,
		AutoFlowCali:         opts.AutoFlowCali,
		AutoOffsetCali:       opts.AutoOffsetCali,
	}

	var logFn func(string)
	if s.cfg.PrintLogs {
		logFn = func(line string) { s.log.Printf("cloudprint %s: %s", sn, line) }
	}

	res, err := cloudprint.Run(ctx, req, cloudprint.Options{
		Helper:  s.cfg.PrintHelper,
		Lib:     s.cfg.PrintLib,
		Timeout: 3 * time.Minute,
		Log:     logFn,
	})
	if err != nil {
		s.log.Printf("cloudprint %s: failed: %v", sn, err)
		return nil, err
	}
	return res, nil
}

// cloudPrintFailure maps a cloud print error to an HTTP status and JSON body.
// Cloudflare replaces 502/504 bodies with its own page, so plugin failures use
// 422 to keep this JSON reaching the caller.
func cloudPrintFailure(err error) (int, map[string]any) {
	status := http.StatusUnprocessableEntity
	body := obj("error", err.Error(), "message", err.Error())
	var pe *cloudprint.PrintError
	switch {
	case errors.Is(err, cloudprint.ErrNoHelper):
		status = http.StatusNotImplemented
	case errors.As(err, &pe):
		body = obj("error", pe.Message, "message", pe.Message, "stage", pe.Stage, "rc", pe.RC, "code", pe.Code)
		switch pe.Code {
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
			status = pe.Code
		}
	}
	return status, body
}

func boolOrDefault(v *bool, def bool) bool {
	if v == nil {
		return def
	}
	return *v
}

func applyFormOverrides(r *http.Request, opts *cloudPrintOptions) {
	if v := strings.TrimSpace(r.FormValue("title")); v != "" && opts.Title == "" {
		opts.Title = v
	}
	if v := strings.TrimSpace(r.FormValue("fileName")); v != "" && opts.FileName == "" {
		opts.FileName = v
	}
	if v := strings.TrimSpace(r.FormValue("bedType")); v != "" && opts.BedType == "" {
		opts.BedType = v
	}
	if v := strings.TrimSpace(r.FormValue("plateIndex")); v != "" && opts.PlateIndex == 0 {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			opts.PlateIndex = n
		}
	}
	parseBoolField := func(name string, dst **bool) {
		if *dst != nil {
			return
		}
		if raw := strings.TrimSpace(r.FormValue(name)); raw != "" {
			if b, err := strconv.ParseBool(raw); err == nil {
				*dst = &b
			}
		}
	}
	parseBoolField("useAms", &opts.UseAMS)
	parseBoolField("bedLeveling", &opts.BedLeveling)
	parseBoolField("flowCali", &opts.FlowCali)
	parseBoolField("vibrationCali", &opts.VibrationCali)
	parseBoolField("layerInspect", &opts.LayerInspect)
	parseBoolField("timelapse", &opts.Timelapse)
}

func sanitizeUploadFilename(candidates ...string) string {
	for _, raw := range candidates {
		base := filepath.Base(strings.TrimSpace(raw))
		if base == "" || base == "." || base == "/" || base == ".." {
			continue
		}
		var b strings.Builder
		for _, r := range base {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
				b.WriteRune(r)
			} else {
				b.WriteByte('_')
			}
		}
		clean := strings.Trim(b.String(), "._")
		if clean == "" {
			continue
		}
		if !strings.HasSuffix(strings.ToLower(clean), ".3mf") {
			clean += ".gcode.3mf"
		}
		return clean
	}
	return "print.gcode.3mf"
}
