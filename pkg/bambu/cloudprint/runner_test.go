package cloudprint

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestChangeUserEnvelopeUsesStringExpiries(t *testing.T) {
	raw, err := (UserSession{
		Token:   "tok-123",
		UID:     "424242",
		Name:    "alice",
		Account: "alice@example.com",
		Avatar:  "https://example.com/a.png",
	}).ChangeUserEnvelope()
	if err != nil {
		t.Fatalf("ChangeUserEnvelope: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	data := parsed["data"].(map[string]any)
	if _, ok := data["expires_in"].(string); !ok {
		t.Fatalf("expires_in must be a string for stock libbambu_networking.so, got %T (%v)", data["expires_in"], data["expires_in"])
	}
	if _, ok := data["refresh_expires_in"].(string); !ok {
		t.Fatalf("refresh_expires_in must be a string, got %T (%v)", data["refresh_expires_in"], data["refresh_expires_in"])
	}
	user := data["user"].(map[string]any)
	if user["uid"] != "424242" || user["name"] != "alice" || user["account"] != "alice@example.com" {
		t.Fatalf("unexpected user object: %+v", user)
	}
}

func TestBuildAMSMapping(t *testing.T) {
	m1, m2 := BuildAMSMapping(true, []int{0, 5, 254})
	if m1 != "[0,5,254]" {
		t.Fatalf("ams_mapping = %q, want [0,5,254]", m1)
	}
	want2 := `[{"ams_id":0,"slot_id":0},{"ams_id":1,"slot_id":1},{"ams_id":255,"slot_id":0}]`
	if m2 != want2 {
		t.Fatalf("ams_mapping2 = %q, want %q", m2, want2)
	}

	m1NoAms, m2NoAms := BuildAMSMapping(false, nil)
	if m1NoAms != "[254]" || m2NoAms != `[{"ams_id":255,"slot_id":0}]` {
		t.Fatalf("no-AMS mapping = (%q, %q)", m1NoAms, m2NoAms)
	}
}

func TestWriteCerts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certs")
	if err := WriteCerts(dir); err != nil {
		t.Fatalf("WriteCerts: %v", err)
	}
	for _, name := range []string{"slicer_base64.cer", "printer.cer"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if !strings.Contains(string(b), "BEGIN CERTIFICATE") {
			t.Fatalf("%s does not contain PEM certificate", name)
		}
	}
}

func TestRunSuccessAndScrubbedEnv(t *testing.T) {
	dir := t.TempDir()
	capturedIn := filepath.Join(dir, "stdin.json")
	capturedEnv := filepath.Join(dir, "env.txt")
	helper := filepath.Join(dir, "fake-bambu-print")
	script := `#!/bin/sh
cat > "` + capturedIn + `"
env > "` + capturedEnv + `"
printf '{"type":"stage","stage":1,"stage_name":"upload","code":50,"message":"50%%"}\n'
printf '{"type":"wait","stage":5,"job_info":{"job_id":987654,"project_id":"12345","profile_id":"67890"}}\n'
printf '{"type":"result","ok":true,"rc":0,"stage":6,"stage_name":"finished","plugin_version":"02.08.04.60"}\n'
`
	if err := os.WriteFile(helper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	t.Setenv("BAMBU_DATA_KEY", "super-secret-data-key")
	t.Setenv("BAMBU_API_KEY", "super-secret-api-key")

	var events []Event
	res, err := Run(context.Background(), Request{
		Serial:      "0300CA631305524",
		Country:     "US",
		User:        UserSession{Token: "tok-abc", UID: "1001", Name: "bob"},
		FilePath:    filepath.Join(dir, "part.gcode.3mf"),
		Title:       "Bench",
		PlateIndex:  1,
		BedType:     "textured_plate",
		UseAMS:      true,
		AMSMapping:  []int{2},
		BedLeveling: true,
		FlowCali:    true,
	}, Options{
		Helper:  helper,
		Lib:     "/opt/custom/libbambu_networking.so",
		Timeout: 10 * time.Second,
		OnEvent: func(ev Event) { events = append(events, ev) },
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.TaskID != "987654" || res.JobID != "987654" || res.ProjectID != "12345" || res.ProfileID != "67890" {
		t.Fatalf("unexpected result IDs: %+v", res)
	}
	if res.PluginVersion != "02.08.04.60" || res.Result != "success" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if len(events) != 3 {
		t.Fatalf("expected 3 events, got %d", len(events))
	}

	envBytes, err := os.ReadFile(capturedEnv)
	if err != nil {
		t.Fatal(err)
	}
	envStr := string(envBytes)
	if strings.Contains(envStr, "super-secret-data-key") || strings.Contains(envStr, "super-secret-api-key") {
		t.Fatalf("API secrets leaked into helper env:\n%s", envStr)
	}
	if !strings.Contains(envStr, "BAMBU_NETWORKING_LIB=/opt/custom/libbambu_networking.so") {
		t.Fatalf("BAMBU_NETWORKING_LIB missing from helper env:\n%s", envStr)
	}

	inBytes, err := os.ReadFile(capturedIn)
	if err != nil {
		t.Fatal(err)
	}
	var got HelperInput
	if err := json.Unmarshal(inBytes, &got); err != nil {
		t.Fatalf("decode helper stdin: %v", err)
	}
	if got.Serial != "0300CA631305524" || got.BedType != "textured_plate" || got.AMSMapping != "[2]" || got.AMSMapping2 != `[{"ams_id":0,"slot_id":2}]` {
		t.Fatalf("unexpected helper stdin: %+v", got)
	}
}

func TestRunErrorAndMissingHelper(t *testing.T) {
	_, err := Run(context.Background(), Request{
		Serial:   "0300CA631305524",
		User:     UserSession{Token: "tok", UID: "1"},
		FilePath: "/tmp/a.3mf",
	}, Options{Helper: "/nonexistent/bambu-print-missing"})
	if !errors.Is(err, ErrNoHelper) {
		t.Fatalf("expected ErrNoHelper, got %v", err)
	}

	dir := t.TempDir()
	helper := filepath.Join(dir, "fail-print")
	script := `#!/bin/sh
cat >/dev/null
printf '{"type":"result","ok":false,"rc":-3120,"code":403,"error":"POST /v1/user-service/my/task failed (rc=-3120)"}\n'
exit 1
`
	if err := os.WriteFile(helper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err = Run(context.Background(), Request{
		Serial:   "0300CA631305524",
		User:     UserSession{Token: "tok", UID: "1"},
		FilePath: "/tmp/a.3mf",
	}, Options{Helper: helper})
	if err == nil || !strings.Contains(err.Error(), "POST /v1/user-service/my/task failed") {
		t.Fatalf("expected task error, got %v", err)
	}
}
