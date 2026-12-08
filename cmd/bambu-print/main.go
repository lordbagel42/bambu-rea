//go:build cgo && linux

// Command bambu-print runs one Bambu Cloud print job through Bambu Studio's
// closed-source network plugin (libbambu_networking.so) in its own short-lived
// process. bambu-api spawns it per cloud-print request so the proprietary
// library never shares an address space with the API.
//
// Protocol: one JSON HelperInput line is read from stdin (never argv, which is
// world-readable). stdout emits newline-delimited JSON Event objects, ending
// with {"type":"result",...}. Diagnostic messages go to stderr.
package main

/*
#cgo CXXFLAGS: -std=c++17 -O2
#cgo LDFLAGS: -lstdc++ -ldl -pthread
#include <stdlib.h>
#include "bridge.h"
*/
import "C"

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"github.com/lordbagel42/bambu-rea/pkg/bambu/cloudprint"
)

const systemCABundle = "/etc/ssl/certs/ca-certificates.crt"

var stdoutMu sync.Mutex

func emitJSON(ev cloudprint.Event) {
	stdoutMu.Lock()
	defer stdoutMu.Unlock()
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	_, _ = os.Stdout.Write(append(b, '\n'))
}

func stageName(stage int) string {
	switch stage {
	case 0:
		return "create"
	case 1:
		return "upload"
	case 2:
		return "waiting"
	case 3:
		return "sending"
	case 4:
		return "record"
	case 5:
		return "wait_printer"
	case 6:
		return "finished"
	case 7:
		return "error"
	default:
		return "unknown"
	}
}

//export goOnPrintEvent
func goOnPrintEvent(kind *C.char, stage C.int, code C.int, msg *C.char) {
	k := C.GoString(kind)
	m := C.GoString(msg)
	ev := cloudprint.Event{
		Type:  k,
		Stage: int(stage),
		Code:  int(code),
	}
	switch k {
	case "stage":
		ev.StageName = stageName(int(stage))
		ev.Message = m
	case "wait":
		if json.Valid([]byte(m)) {
			ev.JobInfo = json.RawMessage(m)
		} else {
			ev.Message = m
		}
	default:
		ev.Message = m
	}
	emitJSON(ev)
}

func defaultLibPath() string {
	if p := strings.TrimSpace(os.Getenv("BAMBU_NETWORKING_LIB")); p != "" {
		return p
	}
	for _, p := range []string{
		"/opt/bambu-plugin/libbambu_networking.so",
		"./libbambu_networking.so",
	} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "/opt/bambu-plugin/libbambu_networking.so"
}

func cstr(s string, allocs *[]unsafe.Pointer) *C.char {
	p := C.CString(s)
	*allocs = append(*allocs, unsafe.Pointer(p))
	return p
}

func main() {
	libPath := flag.String("lib", defaultLibPath(), "path to libbambu_networking.so")
	flag.Parse()

	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4<<20))
	if err != nil {
		fmt.Fprintf(os.Stderr, "bambu-print: read stdin: %v\n", err)
		os.Exit(2)
	}
	var in cloudprint.HelperInput
	if err := json.Unmarshal(raw, &in); err != nil {
		fmt.Fprintf(os.Stderr, "bambu-print: decode request: %v\n", err)
		os.Exit(2)
	}

	// The plugin's statically linked OpenSSL looks for CA roots in its own
	// build prefix, not Debian's, so every HTTPS call fails certificate
	// verification unless SSL_CERT_FILE points at the system bundle.
	if os.Getenv("SSL_CERT_FILE") == "" {
		if _, err := os.Stat(systemCABundle); err == nil {
			_ = os.Setenv("SSL_CERT_FILE", systemCABundle)
		}
	}

	tmpDir, err := os.MkdirTemp("", "bambu-print-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "bambu-print: mkdtemp: %v\n", err)
		os.Exit(1)
	}
	cleanup := func() { _ = os.RemoveAll(tmpDir) }

	dataDir := filepath.Join(tmpDir, "data")
	certDir := filepath.Join(tmpDir, "cert")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		cleanup()
		fmt.Fprintf(os.Stderr, "bambu-print: mkdir data: %v\n", err)
		os.Exit(1)
	}
	if err := cloudprint.WriteCerts(certDir); err != nil {
		cleanup()
		fmt.Fprintf(os.Stderr, "bambu-print: write certs: %v\n", err)
		os.Exit(1)
	}

	var allocs []unsafe.Pointer
	defer func() {
		for _, p := range allocs {
			C.free(p)
		}
	}()

	boolInt := func(b bool) C.int {
		if b {
			return 1
		}
		return 0
	}

	req := C.bp_request_t{
		lib_path:               cstr(*libPath, &allocs),
		expected_abi_prefix:    cstr(cloudprint.PluginABIPrefix, &allocs),
		cert_dir:               cstr(certDir, &allocs),
		data_dir:               cstr(dataDir, &allocs),
		country:                cstr(in.Country, &allocs),
		client_version:         cstr(in.ClientVersion, &allocs),
		user_info_json:         cstr(in.UserInfoJSON, &allocs),
		dev_id:                 cstr(in.Serial, &allocs),
		file_path:              cstr(in.FilePath, &allocs),
		config_path:            cstr(in.ConfigPath, &allocs),
		project_name:           cstr(in.ProjectName, &allocs),
		task_name:              cstr(in.TaskName, &allocs),
		plate_index:            C.int(in.PlateIndex),
		bed_type:               cstr(in.BedType, &allocs),
		use_ams:                boolInt(in.UseAMS),
		ams_mapping:            cstr(in.AMSMapping, &allocs),
		ams_mapping2:           cstr(in.AMSMapping2, &allocs),
		ams_mapping_info:       cstr(in.AMSMappingInfo, &allocs),
		nozzles_info:           cstr(in.NozzlesInfo, &allocs),
		nozzle_mapping:         cstr(in.NozzleMapping, &allocs),
		bed_leveling:           boolInt(in.BedLeveling),
		flow_cali:              boolInt(in.FlowCali),
		vibration_cali:         boolInt(in.VibrationCali),
		layer_inspect:          boolInt(in.LayerInspect),
		record_timelapse:       boolInt(in.RecordTimelapse),
		timelapse_use_internal: boolInt(in.TimelapseUseInternal),
		auto_bed_leveling:      C.int(in.AutoBedLeveling),
		auto_flow_cali:         C.int(in.AutoFlowCali),
		auto_offset_cali:       C.int(in.AutoOffsetCali),
		connect_timeout_ms:     C.int(in.ConnectTimeoutMs),
		cert_settle_ms:         C.int(in.CertSettleMs),
		print_timeout_ms:       C.int(in.PrintTimeoutMs),
	}

	var res C.bp_result_t
	_ = C.bp_run_cloud_print(&req, &res)

	ev := cloudprint.Event{
		Type:          "result",
		OK:            res.ok != 0,
		RC:            int(res.rc),
		Stage:         int(res.stage),
		StageName:     stageName(int(res.stage)),
		Code:          int(res.code),
		PluginVersion: C.GoString(&res.plugin_version[0]),
		Error:         C.GoString(&res.error[0]),
	}
	if ji := strings.TrimSpace(C.GoString(&res.job_info[0])); ji != "" {
		if json.Valid([]byte(ji)) {
			ev.JobInfo = json.RawMessage(ji)
		} else {
			ev.Message = ji
		}
	}
	emitJSON(ev)
	cleanup()

	if res.ok != 0 {
		C.bp_fast_exit(0)
	}
	C.bp_fast_exit(1)
}
