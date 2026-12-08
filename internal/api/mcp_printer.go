package api

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lordbagel42/bambu-rea/pkg/bambu/cloud/model"
	"github.com/lordbagel42/bambu-rea/pkg/bambu/mqtt"
)

// This file holds the MCP tools an agent uses day to day: a decoded printer
// summary, starting a sliced file, and plain controls that hide the Bambu
// wire vocabulary. send_command and send_gcode stay as escape hatches.

// printStages are Bambu Studio's names for stg_cur.
var printStages = map[int]string{
	1: "Auto bed leveling", 2: "Heatbed preheating", 3: "Sweeping XY mech mode", 4: "Changing filament",
	5: "M400 pause", 6: "Paused: filament runout", 7: "Heating hotend", 8: "Calibrating extrusion",
	9: "Scanning bed surface", 10: "Inspecting first layer", 11: "Identifying build plate type",
	12: "Calibrating Micro Lidar", 13: "Homing toolhead", 14: "Cleaning nozzle tip",
	15: "Checking extruder temperature", 16: "Paused by the user", 17: "Paused: front cover falling",
	18: "Calibrating the micro lidar", 19: "Calibrating extrusion flow", 20: "Paused: nozzle temperature malfunction",
	21: "Paused: heatbed temperature malfunction", 22: "Unloading filament", 23: "Paused: skipped step",
	24: "Loading filament", 25: "Calibrating motor noise", 26: "Paused: AMS lost",
	27: "Paused: heatbreak fan too slow", 28: "Paused: chamber temperature control error", 29: "Cooling chamber",
	30: "Paused by inserted G-code", 31: "Motor noise showoff", 32: "Paused: nozzle filament covered",
	33: "Paused: cutter error", 34: "Paused: first layer error", 35: "Paused: nozzle clog",
}

var speedModes = map[int]string{1: "silent", 2: "standard", 3: "sport", 4: "ludicrous"}

// busyStates are gcode_state values during which a new print cannot start.
var busyStates = map[string]bool{"RUNNING": true, "PAUSE": true, "PREPARE": true, "SLICING": true}

func numOf(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case int:
		return float64(t), true
	case int64:
		return float64(t), true
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
		return f, err == nil
	}
	return 0, false
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }

// hmsCatalog caches Bambu's published HMS and print-error descriptions
// (the same list Handy and Studio download).
var hmsCatalog struct {
	sync.Mutex
	hms, errs map[string]string
	fetched   time.Time
}

// hmsTexts returns the cached catalog, refreshing it at most every 24 hours
// (10 minutes after a failure). Only one caller fetches; others use the
// cached maps, which are replaced but never modified.
func (s *Server) hmsTexts() (hms, errs map[string]string) {
	hmsCatalog.Lock()
	hms, errs = hmsCatalog.hms, hmsCatalog.errs
	stale := (hms == nil && time.Since(hmsCatalog.fetched) > 10*time.Minute) || time.Since(hmsCatalog.fetched) > 24*time.Hour
	if stale {
		hmsCatalog.fetched = time.Now()
	}
	hmsCatalog.Unlock()
	if !stale || s.cfg.Region.HMSBaseURL == "" {
		return hms, errs
	}
	if h, e, ok := fetchHMSCatalog(s.cfg.Region.HMSBaseURL); ok {
		hmsCatalog.Lock()
		hmsCatalog.hms, hmsCatalog.errs = h, e
		hmsCatalog.Unlock()
		return h, e
	}
	return hms, errs
}

func fetchHMSCatalog(base string) (hms, errs map[string]string, ok bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/query.php?lang=en", nil)
	if err != nil {
		return nil, nil, false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, nil, false
	}
	defer resp.Body.Close()
	type entries struct {
		En []struct{ Ecode, Intro string } `json:"en"`
	}
	var body struct {
		Data struct {
			DeviceHMS   entries `json:"device_hms"`
			DeviceError entries `json:"device_error"`
		} `json:"data"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&body) != nil {
		return nil, nil, false
	}
	index := func(m entries) map[string]string {
		out := map[string]string{}
		for _, e := range m.En {
			if e.Intro != "" {
				out[strings.ToUpper(e.Ecode)] = e.Intro
			}
		}
		return out
	}
	return index(body.Data.DeviceHMS), index(body.Data.DeviceError), true
}

type hmsAlert struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Text     string `json:"text,omitempty"`
	Wiki     string `json:"wiki"`
}

func hmsAlerts(raw any, texts map[string]string) []hmsAlert {
	list, _ := raw.([]any)
	out := []hmsAlert{}
	for _, item := range list {
		m, _ := item.(map[string]any)
		a, ok1 := numOf(m["attr"])
		c, ok2 := numOf(m["code"])
		if !ok1 || !ok2 {
			continue
		}
		attr, code := uint32(a), uint32(c)
		id := fmt.Sprintf("%04X_%04X_%04X_%04X", attr>>16, attr&0xffff, code>>16, code&0xffff)
		sev := map[uint32]string{1: "fatal", 2: "serious", 3: "common", 4: "info"}[code>>16]
		if sev == "" {
			sev = "unknown"
		}
		out = append(out, hmsAlert{
			Code: id, Severity: sev,
			Text: texts[fmt.Sprintf("%08X%08X", attr, code)],
			Wiki: "https://wiki.bambulab.com/en/x1/troubleshooting/hmscode/" + id,
		})
	}
	return out
}

func trayColor(v any) string {
	s, _ := v.(string)
	if len(s) >= 6 {
		return "#" + strings.ToUpper(s[:6])
	}
	return ""
}

// summarizePrinter turns a raw push_status report into what a person asks
// about: state, progress, temperatures, fans, alerts and loaded filament.
func (s *Server) summarizePrinter(st *mqtt.DeviceState) map[string]any {
	p := st.Print
	hmsText, errText := s.hmsTexts()
	str := func(k string) string { v, _ := p[k].(string); return v }
	num := func(k string) (float64, bool) { return numOf(p[k]) }

	state := strings.ToUpper(str("gcode_state"))
	if state == "" {
		state = "UNKNOWN" // no full report yet; refresh=true asks for one
	}
	out := map[string]any{"serial": st.Serial, "updatedAt": st.UpdatedAt, "state": state}
	stage, hasStage := num("stg_cur")
	if hasStage {
		if name := printStages[int(stage)]; name != "" && state != "IDLE" && state != "FINISH" {
			out["stage"] = name
		}
		if state == "RUNNING" && int(stage) == 16 {
			out["state"] = "PAUSE"
		}
	}

	if name := str("subtask_name"); name != "" {
		job := map[string]any{"name": name}
		if v, ok := num("mc_percent"); ok {
			job["progress_percent"] = int(v)
		}
		if v, ok := num("mc_remaining_time"); ok && busyStates[state] {
			job["remaining_minutes"] = int(v)
		}
		if l, ok := num("layer_num"); ok {
			if t, ok := num("total_layer_num"); ok && t > 0 {
				job["layer"] = fmt.Sprintf("%d/%d", int(l), int(t))
			}
		}
		if id := str("task_id"); id != "" && id != "0" {
			job["task_id"] = id
		}
		out["job"] = job
	}

	temps := map[string]any{}
	for _, h := range []struct{ name, cur, target string }{{"nozzle", "nozzle_temper", "nozzle_target_temper"}, {"bed", "bed_temper", "bed_target_temper"}} {
		if c, ok := num(h.cur); ok {
			t, _ := num(h.target)
			temps[h.name] = map[string]any{"current": round1(c), "target": round1(t)}
		}
	}
	out["temperatures_c"] = temps

	// Fan speeds are 0-15 steps; Studio shows floor(v/1.5)*10 percent.
	fans := map[string]any{}
	for _, f := range []struct{ name, key string }{{"part", "cooling_fan_speed"}, {"aux", "big_fan1_speed"}, {"chamber", "big_fan2_speed"}} {
		if v, ok := num(f.key); ok && (f.name == "part" || v > 0) {
			fans[f.name] = int(math.Floor(v/1.5) * 10)
		}
	}
	out["fans_percent"] = fans

	if v, ok := num("spd_lvl"); ok && speedModes[int(v)] != "" {
		out["speed_mode"] = speedModes[int(v)]
	}
	if lights, ok := p["lights_report"].([]any); ok {
		l := map[string]bool{}
		for _, item := range lights {
			m, _ := item.(map[string]any)
			node, _ := m["node"].(string)
			mode, _ := m["mode"].(string)
			if node != "" {
				l[strings.TrimSuffix(node, "_light")] = mode == "on" || mode == "flashing"
			}
		}
		out["lights_on"] = l
	}
	nozzle := map[string]any{}
	if d := str("nozzle_diameter"); d != "" {
		nozzle["diameter_mm"] = d
	}
	if t := str("nozzle_type"); t != "" {
		nozzle["type"] = strings.ReplaceAll(t, "_", " ")
	}
	out["nozzle"] = nozzle
	if b := str("bed_type"); b != "" {
		out["bed_type"] = b
	}

	alerts := hmsAlerts(p["hms"], hmsText)
	out["hms"] = alerts
	if v, ok := num("print_error"); ok && v != 0 {
		code := uint32(v)
		pe := map[string]any{"code": fmt.Sprintf("%04X-%04X", code>>16, code&0xffff)}
		if t := errText[fmt.Sprintf("%08X", code)]; t != "" {
			pe["text"] = t
		}
		out["print_error"] = pe
	}

	filament := map[string]any{}
	if ams, ok := p["ams"].(map[string]any); ok {
		var trays []map[string]any
		units, _ := ams["ams"].([]any)
		for _, u := range units {
			um, _ := u.(map[string]any)
			unitID, _ := numOf(um["id"])
			list, _ := um["tray"].([]any)
			for _, t := range list {
				tm, _ := t.(map[string]any)
				slot, _ := numOf(tm["id"])
				typ, _ := tm["tray_type"].(string)
				if typ == "" {
					continue
				}
				tray := map[string]any{
					"slot": fmt.Sprintf("%c%d", 'A'+int(unitID), int(slot)+1), "tray_index": int(unitID)*4 + int(slot),
					"type": typ, "color": trayColor(tm["tray_color"]),
				}
				if r, ok := numOf(tm["remain"]); ok && r >= 0 {
					tray["remain_percent"] = int(r)
				}
				trays = append(trays, tray)
			}
		}
		if len(trays) > 0 {
			filament["ams"] = trays
		}
		if now, ok := ams["tray_now"].(string); ok {
			switch now {
			case "254":
				filament["active"] = "external spool"
			case "255", "":
			default:
				filament["active_tray_index"] = now
			}
		}
	}
	if vt, ok := p["vt_tray"].(map[string]any); ok {
		if typ, _ := vt["tray_type"].(string); typ != "" {
			filament["external_spool"] = map[string]any{"type": typ, "color": trayColor(vt["tray_color"])}
		}
	}
	out["filament"] = filament
	if w := str("wifi_signal"); w != "" {
		out["wifi_signal"] = w
	}
	return out
}

// modelKey compares OrcaSlicer's printer_model ("Bambu Lab X1 Carbon") with
// the cloud's product name ("X1 Carbon") ignoring case, spacing and the brand.
func modelKey(name string) string {
	name = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(name)), "bambu lab")
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, name)
}

// boundPrinter finds a printer on the account, so tools fail fast with a
// clear message instead of after a 40 s plugin login.
func boundPrinter(ctx context.Context, sess *principal, serial string) (*model.DeviceData, error) {
	list, err := sess.cloud.GetIotServiceApiUserBind(ctx, nil)
	if err != nil {
		return nil, err
	}
	for i := range list.Devices {
		if strings.EqualFold(list.Devices[i].DeviceId, serial) {
			return &list.Devices[i], nil
		}
	}
	return nil, fmt.Errorf("printer %s is not bound to this Bambu account; call list_printers for serials", serial)
}

type printerSummary struct {
	Serial         string `json:"serial"`
	Name           string `json:"name"`
	Model          string `json:"model"`
	ModelID        string `json:"model_id"`
	Online         bool   `json:"online"`
	Status         string `json:"status,omitempty"`
	NozzleDiameter string `json:"nozzle_diameter_mm,omitempty"`
}

func summarizeBindList(list model.DeviceModel) map[string]any {
	out := []printerSummary{}
	for _, d := range list.Devices {
		out = append(out, printerSummary{Serial: d.DeviceId, Name: d.Name, Model: d.ProductName, ModelID: d.ModelName, Online: d.IsOnline, Status: string(d.PrintStatus), NozzleDiameter: d.NozzleDiameter})
	}
	return map[string]any{"printers": out}
}

// sliced3MF is what print_file reads from a sliced archive before sending it.
type sliced3MF struct {
	plates         []int
	nozzleDiameter string
	printerModelID string
	printerModel   string // e.g. "Bambu Lab A1 mini", from project_settings.config
}

const maxSliced3MFExpanded = 1 << 30

var (
	plateGcodeRe    = regexp.MustCompile(`^Metadata/plate_(\d+)\.gcode$`)
	sliceMetaRe     = regexp.MustCompile(`<metadata\s+key="(nozzle_diameters|printer_model_id)"\s+value="([^"]*)"`)
	emptyModelIDRe  = regexp.MustCompile(`(<metadata\s+key="printer_model_id"\s+value=")("\s*/>)`)
	modelIDSafeChar = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

func inspectSliced3MF(data []byte) (*sliced3MF, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, errors.New("file is not a 3MF (zip) archive")
	}
	info := &sliced3MF{}
	var expanded uint64
	for _, f := range zr.File {
		expanded += f.UncompressedSize64
		if expanded > maxSliced3MFExpanded {
			return nil, errors.New("3MF expands to more than 1 GiB")
		}
		if f.Name == "Metadata/project_settings.config" && f.UncompressedSize64 < 16<<20 {
			if rc, err := f.Open(); err == nil {
				var settings struct {
					PrinterModel string `json:"printer_model"`
				}
				_ = json.NewDecoder(rc).Decode(&settings)
				rc.Close()
				info.printerModel = settings.PrinterModel
			}
		}
		if m := plateGcodeRe.FindStringSubmatch(f.Name); m != nil {
			n, _ := strconv.Atoi(m[1])
			info.plates = append(info.plates, n)
		}
		if f.Name == "Metadata/slice_info.config" && f.UncompressedSize64 < 4<<20 {
			rc, err := f.Open()
			if err != nil {
				continue
			}
			b, _ := io.ReadAll(rc)
			rc.Close()
			for _, m := range sliceMetaRe.FindAllStringSubmatch(string(b), -1) {
				switch m[1] {
				case "nozzle_diameters":
					if info.nozzleDiameter == "" {
						info.nozzleDiameter = strings.TrimSpace(strings.Split(m[2], ",")[0])
					}
				case "printer_model_id":
					info.printerModelID = m[2]
				}
			}
		}
	}
	if len(info.plates) == 0 {
		return nil, errors.New("the 3MF has no sliced plates (Metadata/plate_N.gcode); slice it and export the plate sliced file (.gcode.3mf) first")
	}
	return info, nil
}

// setPrinterModelID fills an empty printer_model_id in slice_info.config,
// which OrcaSlicer leaves blank and Bambu Cloud needs to accept the task.
func setPrinterModelID(data []byte, modelID string) ([]byte, error) {
	if !modelIDSafeChar.MatchString(modelID) {
		return data, nil
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range zr.File {
		if f.Name != "Metadata/slice_info.config" {
			// Copy other entries without recompressing them.
			if err := zw.Copy(f); err != nil {
				return nil, err
			}
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		content, err := io.ReadAll(io.LimitReader(rc, 4<<20))
		rc.Close()
		if err != nil {
			return nil, err
		}
		content = emptyModelIDRe.ReplaceAll(content, []byte("${1}"+modelID+"${2}"))
		w, err := zw.CreateHeader(&zip.FileHeader{Name: f.Name, Method: zip.Deflate, Modified: f.Modified})
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(content); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// publicOnlyTransport refuses to connect to loopback, private, link-local and
// other non-public addresses, so file_url cannot reach the server's network.
var publicOnlyTransport = &http.Transport{
	Proxy: nil,
	DialContext: (&net.Dialer{Timeout: 15 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return err
		}
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
			return fmt.Errorf("file_url resolves to a non-public address")
		}
		return nil
	}}).DialContext,
	TLSHandshakeTimeout:   15 * time.Second,
	ResponseHeaderTimeout: 30 * time.Second,
}

// fetchPrintFile downloads a sliced file from a public HTTPS URL.
func fetchPrintFile(ctx context.Context, raw string) ([]byte, string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, "", errors.New("file_url must be an https:// URL without credentials")
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "bambu-api/1.0")
	client := &http.Client{Transport: publicOnlyTransport, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" || len(via) > 5 {
			return errors.New("redirect to a non-HTTPS URL or too many redirects")
		}
		return nil
	}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("download file_url: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("download file_url: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxCloudPrintUploadBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("download file_url: %w", err)
	}
	if len(data) > maxCloudPrintUploadBytes {
		return nil, "", fmt.Errorf("file is larger than %d MiB", maxCloudPrintUploadBytes>>20)
	}
	name := filepath.Base(u.Path)
	if !strings.HasSuffix(strings.ToLower(name), ".3mf") {
		name = ""
	}
	return data, name, nil
}

type printFileArgs struct {
	Serial          string `json:"serial" jsonschema:"printer serial number, from list_printers"`
	FileURL         string `json:"file_url,omitempty" jsonschema:"HTTPS URL of a sliced .gcode.3mf (up to 64 MiB). Give file_url or file_base64."`
	FileBase64      string `json:"file_base64,omitempty" jsonschema:"the sliced .gcode.3mf as standard base64, such as orca-slicer get3mf output"`
	FileName        string `json:"file_name,omitempty" jsonschema:"file name to store in the cloud, default from the URL or print.gcode.3mf"`
	Title           string `json:"title,omitempty" jsonschema:"job name on the printer and in Bambu Handy, default the file name"`
	Plate           int    `json:"plate,omitempty" jsonschema:"plate number in the file, default 1"`
	UseAMS          bool   `json:"use_ams,omitempty" jsonschema:"feed from the AMS; default false prints from the external spool"`
	AMSMapping      []int  `json:"ams_mapping,omitempty" jsonschema:"with use_ams: tray_index from printer_status for each filament in the file, in order (AMS A slot 1 = 0, A4 = 3, B1 = 4)"`
	BedLeveling     *bool  `json:"bed_leveling,omitempty" jsonschema:"auto bed leveling before printing, default true"`
	FlowCalibration *bool  `json:"flow_calibration,omitempty" jsonschema:"flow dynamics calibration, default true"`
	Timelapse       bool   `json:"timelapse,omitempty" jsonschema:"record a timelapse, default false"`
}

type controlPrintArgs struct {
	Serial string `json:"serial" jsonschema:"printer serial number"`
	Action string `json:"action" jsonschema:"pause, resume or stop (stop cancels the job and cannot be undone)"`
}

type temperatureArgs struct {
	Serial  string  `json:"serial" jsonschema:"printer serial number"`
	Heater  string  `json:"heater" jsonschema:"nozzle or bed"`
	Celsius float64 `json:"celsius" jsonschema:"target temperature; 0 turns the heater off"`
}

type fanArgs struct {
	Serial  string `json:"serial" jsonschema:"printer serial number"`
	Fan     string `json:"fan" jsonschema:"part, aux or chamber (A1 series has only part)"`
	Percent int    `json:"percent" jsonschema:"0 to 100"`
}

type lightArgs struct {
	Serial string `json:"serial" jsonschema:"printer serial number"`
	On     bool   `json:"on" jsonschema:"true to turn the light on"`
	Light  string `json:"light,omitempty" jsonschema:"chamber (default) or work"`
}

type speedArgs struct {
	Serial string `json:"serial" jsonschema:"printer serial number"`
	Mode   string `json:"mode" jsonschema:"silent, standard, sport or ludicrous"`
}

type serialArgs struct {
	Serial string `json:"serial" jsonschema:"printer serial number"`
}

// toolFailure returns a tool error whose text is JSON the agent can act on.
func toolFailure(body map[string]any) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: string(mustJSON(body))}}}
}

func (s *Server) runPrinterCommand(ctx context.Context, req *mcp.CallToolRequest, serial, label string, cmd mqtt.Command) (*mcp.CallToolResult, any, error) {
	c, err := s.mcpPrinter(ctx, req, serial)
	if err != nil {
		return nil, nil, err
	}
	res, err := s.execCommand(ctx, c, serial, cmd)
	if err != nil {
		return nil, nil, err
	}
	if res.failed() {
		return nil, nil, fmt.Errorf("printer rejected %s: result=%s reason=%s errno=%d err_code=%d", label, res.Result, res.Reason, res.Errno, res.ErrCode)
	}
	return nil, map[string]any{"ok": true, "serial": serial, "done": label}, nil
}

func (s *Server) addMCPPrinterTools(server *mcp.Server, mutating *mcp.ToolAnnotations) {
	mcp.AddTool(server, &mcp.Tool{Name: "print_file", Description: "Start printing a sliced .gcode.3mf on a printer through Bambu Cloud, the way Bambu Studio's Print button does (works with Developer Mode off). Checks first that the printer is online and idle and that the file was sliced for its nozzle size. Takes 40-90 s; if the call times out, do not retry: check printer_status first, because the job may have started. Starts a real print: only use when the user asks.", Annotations: mutating},
		func(ctx context.Context, req *mcp.CallToolRequest, in printFileArgs) (*mcp.CallToolResult, any, error) {
			if strings.TrimSpace(in.Serial) == "" {
				return nil, nil, errors.New("serial is required; call list_printers first")
			}
			if !s.cloudPrintAvailable() {
				return nil, nil, errors.New("cloud print is not configured on this server (bambu-print helper not installed)")
			}
			var data []byte
			name := in.FileName
			switch {
			case in.FileURL != "" && in.FileBase64 != "":
				return nil, nil, errors.New("give file_url or file_base64, not both")
			case in.FileURL != "":
				d, urlName, err := fetchPrintFile(ctx, in.FileURL)
				if err != nil {
					return nil, nil, err
				}
				data = d
				if name == "" {
					name = urlName
				}
			case in.FileBase64 != "":
				d, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in.FileBase64))
				if err != nil {
					return nil, nil, fmt.Errorf("file_base64 is not valid base64: %v", err)
				}
				if len(d) > maxCloudPrintUploadBytes {
					return nil, nil, fmt.Errorf("file is larger than %d MiB", maxCloudPrintUploadBytes>>20)
				}
				data = d
			default:
				return nil, nil, errors.New("file_url or file_base64 is required")
			}
			info, err := inspectSliced3MF(data)
			if err != nil {
				return nil, nil, err
			}
			plate := in.Plate
			if plate <= 0 {
				plate = 1
			}
			hasPlate := false
			for _, n := range info.plates {
				hasPlate = hasPlate || n == plate
			}
			if !hasPlate {
				return nil, nil, fmt.Errorf("plate %d is not sliced in this file; sliced plates: %v", plate, info.plates)
			}

			sess, err := s.mcpSession(ctx, req)
			if err != nil {
				return nil, nil, err
			}
			dev, err := boundPrinter(ctx, sess, in.Serial)
			if err != nil {
				return nil, nil, err
			}
			if !dev.IsOnline {
				return nil, nil, fmt.Errorf("printer %s (%s) is offline", dev.Name, in.Serial)
			}
			c, err := sess.MQTT(ctx, s.cfg.Region)
			if err != nil {
				return nil, nil, err
			}
			st, err := s.printerState(ctx, c, dev.DeviceId, true)
			if err != nil {
				return nil, nil, fmt.Errorf("read printer state: %w", err)
			}
			gs, _ := st.Print["gcode_state"].(string)
			switch {
			case gs == "":
				return nil, nil, fmt.Errorf("printer %s has not reported its state yet; try again in a few seconds", dev.Name)
			case busyStates[strings.ToUpper(gs)]:
				return nil, nil, fmt.Errorf("printer %s is busy (%s); wait for the current job to finish or stop it with control_print first", dev.Name, gs)
			}
			// The file must be sliced for this printer model and nozzle.
			if info.printerModel != "" && dev.ProductName != "" && modelKey(info.printerModel) != modelKey(dev.ProductName) {
				return nil, nil, fmt.Errorf("file was sliced for a %s but %s is a %s; slice again for this printer", info.printerModel, dev.Name, dev.ProductName)
			}
			if info.printerModelID != "" && dev.ModelName != "" && !strings.EqualFold(info.printerModelID, dev.ModelName) {
				return nil, nil, fmt.Errorf("file was sliced for printer model %s but %s is model %s (%s); slice again for this printer", info.printerModelID, dev.Name, dev.ModelName, dev.ProductName)
			}
			nozzleCheck := "skipped: the printer or file does not report a nozzle size"
			if pn, ok := numOf(st.Print["nozzle_diameter"]); ok && info.nozzleDiameter != "" {
				if fn, err := strconv.ParseFloat(info.nozzleDiameter, 64); err == nil {
					if math.Abs(pn-fn) > 0.01 {
						return nil, nil, fmt.Errorf("file was sliced for a %s mm nozzle but %s has a %g mm nozzle; slice again with the printer's %g nozzle profile", info.nozzleDiameter, dev.Name, pn, pn)
					}
					nozzleCheck = fmt.Sprintf("matched %g mm", pn)
				}
			}
			if info.printerModelID == "" && dev.ModelName != "" {
				if patched, err := setPrinterModelID(data, dev.ModelName); err == nil {
					data = patched
				}
			}

			baseName := sanitizeUploadFilename(name)
			tmpDir, err := os.MkdirTemp("", "bambu-cloudprint-*")
			if err != nil {
				return nil, nil, err
			}
			defer os.RemoveAll(tmpDir)
			filePath := filepath.Join(tmpDir, baseName)
			if err := os.WriteFile(filePath, data, 0o600); err != nil {
				return nil, nil, err
			}
			opts := cloudPrintOptions{
				Title: in.Title, PlateIndex: plate, AMSMapping: in.AMSMapping,
				BedLeveling: in.BedLeveling, FlowCali: in.FlowCalibration, Timelapse: &in.Timelapse,
			}
			if in.UseAMS {
				opts.UseAMS = &in.UseAMS // otherwise an ams_mapping alone selects the AMS
			}
			res, err := s.startCloudPrint(ctx, sess, dev.DeviceId, filePath, baseName, opts)
			if err != nil {
				_, body := cloudPrintFailure(err)
				body["hint"] = "The print did not start. Check printer_status for HMS alerts, which can block new jobs until dismissed on the printer."
				return toolFailure(body), nil, nil
			}
			return nil, map[string]any{
				"ok": true, "serial": dev.DeviceId, "printer": dev.Name, "task_id": res.TaskID, "plate": plate, "nozzle_check": nozzleCheck,
				"next": "The printer now runs its preparation (heating, leveling, calibration) before the first layer. Follow it with printer_status.",
			}, nil
		})

	mcp.AddTool(server, &mcp.Tool{Name: "control_print", Description: "Pause, resume or stop the current print. Stop cancels the job for good. Only use when the user asks.", Annotations: mutating},
		func(ctx context.Context, req *mcp.CallToolRequest, in controlPrintArgs) (*mcp.CallToolResult, any, error) {
			name := map[string]string{"pause": "Pause", "resume": "Resume", "stop": "Stop"}[strings.ToLower(strings.TrimSpace(in.Action))]
			if name == "" {
				return nil, nil, errors.New("action must be pause, resume or stop")
			}
			sp, _ := mqtt.SpecByName(name)
			cmd, err := mqtt.Build(sp, map[string]any{})
			if err != nil {
				return nil, nil, err
			}
			return s.runPrinterCommand(ctx, req, in.Serial, strings.ToLower(name), cmd)
		})

	mcp.AddTool(server, &mcp.Tool{Name: "set_temperature", Description: "Set the nozzle or bed target temperature in °C (0 turns it off). Changes printer state: only use when the user asks.", Annotations: mutating},
		func(ctx context.Context, req *mcp.CallToolRequest, in temperatureArgs) (*mcp.CallToolResult, any, error) {
			limit := map[string]float64{"nozzle": 300, "bed": 120}[in.Heater]
			if limit == 0 {
				return nil, nil, errors.New("heater must be nozzle or bed")
			}
			if in.Celsius < 0 || in.Celsius > limit {
				return nil, nil, fmt.Errorf("%s temperature must be 0-%.0f °C", in.Heater, limit)
			}
			gcode := fmt.Sprintf("M140 S%.0f\n", in.Celsius)
			if in.Heater == "nozzle" {
				gcode = fmt.Sprintf("M104 S%.0f\n", in.Celsius)
			}
			return s.runPrinterCommand(ctx, req, in.Serial, fmt.Sprintf("%s target %.0f °C", in.Heater, in.Celsius), mqtt.GcodeLine(mqtt.GcodeLineParams{Param: gcode}))
		})

	mcp.AddTool(server, &mcp.Tool{Name: "set_fan", Description: "Set a fan's speed in percent. Changes printer state: only use when the user asks.", Annotations: mutating},
		func(ctx context.Context, req *mcp.CallToolRequest, in fanArgs) (*mcp.CallToolResult, any, error) {
			index := map[string]int{"part": 1, "aux": 2, "chamber": 3}[in.Fan]
			if index == 0 {
				return nil, nil, errors.New("fan must be part, aux or chamber")
			}
			if in.Percent < 0 || in.Percent > 100 {
				return nil, nil, errors.New("percent must be 0-100")
			}
			// M106 takes 0-255; P1 part, P2 aux, P3 chamber.
			gcode := fmt.Sprintf("M106 P%d S%d\n", index, int(math.Round(float64(in.Percent)*2.55)))
			return s.runPrinterCommand(ctx, req, in.Serial, fmt.Sprintf("%s fan %d%%", in.Fan, in.Percent), mqtt.GcodeLine(mqtt.GcodeLineParams{Param: gcode}))
		})

	mcp.AddTool(server, &mcp.Tool{Name: "set_light", Description: "Turn the chamber or work light on or off.", Annotations: mutating},
		func(ctx context.Context, req *mcp.CallToolRequest, in lightArgs) (*mcp.CallToolResult, any, error) {
			light := in.Light
			if light == "" {
				light = "chamber"
			}
			node := map[string]string{"chamber": "chamber_light", "work": "work_light"}[light]
			if node == "" {
				return nil, nil, errors.New("light must be chamber or work")
			}
			mode := "off"
			if in.On {
				mode = "on"
			}
			return s.runPrinterCommand(ctx, req, in.Serial, light+" light "+mode, mqtt.LedCtrl(mqtt.LedCtrlParams{LedNode: node, LedMode: mode}))
		})

	mcp.AddTool(server, &mcp.Tool{Name: "set_print_speed", Description: "Change the speed mode of the running print. Changes printer state: only use when the user asks.", Annotations: mutating},
		func(ctx context.Context, req *mcp.CallToolRequest, in speedArgs) (*mcp.CallToolResult, any, error) {
			level := map[string]string{"silent": "1", "standard": "2", "sport": "3", "ludicrous": "4"}[strings.ToLower(in.Mode)]
			if level == "" {
				return nil, nil, errors.New("mode must be silent, standard, sport or ludicrous")
			}
			sp, _ := mqtt.SpecByName("PrintSpeed")
			cmd, err := mqtt.Build(sp, map[string]any{"param": level})
			if err != nil {
				return nil, nil, err
			}
			return s.runPrinterCommand(ctx, req, in.Serial, "speed "+strings.ToLower(in.Mode), cmd)
		})

	mcp.AddTool(server, &mcp.Tool{Name: "clear_print_error", Description: "Clear the printer's current print error (print_error in printer_status), like dismissing it on the screen. HMS alerts clear on their own once the cause is gone. Only use when the user asks.", Annotations: mutating},
		func(ctx context.Context, req *mcp.CallToolRequest, in serialArgs) (*mcp.CallToolResult, any, error) {
			c, err := s.mcpPrinter(ctx, req, in.Serial)
			if err != nil {
				return nil, nil, err
			}
			st, err := s.printerState(ctx, c, in.Serial, false)
			if err != nil {
				return nil, nil, err
			}
			params := map[string]any{}
			if v, ok := numOf(st.Print["print_error"]); ok {
				params["print_error"] = int(v)
			}
			if id, ok := st.Print["subtask_id"].(string); ok && id != "" {
				params["subtask_id"] = id
			}
			sp, _ := mqtt.SpecByName("CleanPrintError")
			cmd, err := mqtt.Build(sp, params)
			if err != nil {
				return nil, nil, err
			}
			return s.runPrinterCommand(ctx, req, in.Serial, "clear print error", cmd)
		})
}
