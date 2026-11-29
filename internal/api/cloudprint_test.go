package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lordbagel42/bambu-rea/pkg/bambu/cloud"
	"github.com/lordbagel42/bambu-rea/pkg/bambu/cloudprint"
)

func buildMultipartPrintRequest(t *testing.T, url, token, filename string, fileBytes []byte, optionsJSON string) *http.Request {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if filename != "" {
		fw, err := mw.CreateFormFile("file", filename)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(fileBytes); err != nil {
			t.Fatal(err)
		}
	}
	if optionsJSON != "" {
		if err := mw.WriteField("options", optionsJSON); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, url, &body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req
}

func TestCloudPrintEndpoint(t *testing.T) {
	bambu, _ := fakeCloud(t)
	region := cloud.RegionIntl
	region.APIBaseURL = bambu.URL + "/v1/"
	region.MallAPIBaseURL = bambu.URL + "/mall"

	dir := t.TempDir()
	capturedIn := filepath.Join(dir, "helper-in.json")
	capturedFile := filepath.Join(dir, "copied.3mf")
	helper := filepath.Join(dir, "fake-bambu-print")
	script := `#!/bin/sh
cat > "` + capturedIn + `"
python3 -c 'import json, shutil, sys; d=json.load(open(sys.argv[1])); shutil.copyfile(d["file_path"], sys.argv[2])' "` + capturedIn + `" "` + capturedFile + `"
printf '{"type":"stage","stage":3,"stage_name":"sending","code":100,"message":""}\n'
printf '{"type":"wait","stage":5,"job_info":{"job_id":555123,"project_id":"9001","profile_id":"9002"}}\n'
printf '{"type":"result","ok":true,"rc":0,"stage":6,"stage_name":"finished","plugin_version":"02.08.04.60"}\n'
`
	if err := os.WriteFile(helper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	s := New(Config{
		Region:      region,
		Logger:      log.New(io.Discard, "", 0),
		PrintHelper: helper,
	})
	t.Cleanup(s.Close)
	hs := httptest.NewServer(s)
	t.Cleanup(hs.Close)

	// Log in via fakeCloud to get a valid token.
	loginReq, _ := http.NewRequest(http.MethodPost, hs.URL+"/v1/auth/login", strings.NewReader(`{"account":"u42@example.com","code":"123456"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginResp, err := http.DefaultClient.Do(loginReq)
	if err != nil {
		t.Fatal(err)
	}
	var loginBody struct {
		AccessToken string `json:"accessToken"`
	}
	_ = json.NewDecoder(loginResp.Body).Decode(&loginBody)
	loginResp.Body.Close()
	if loginBody.AccessToken == "" {
		t.Fatal("failed to get fake access token")
	}

	// 1. Missing auth -> 401
	req := buildMultipartPrintRequest(t, hs.URL+"/v1/printers/0300CA631305524/cloud-print", "", "part.gcode.3mf", []byte("PK\x03\x04fake"), "")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", resp.StatusCode)
	}

	// 2. Missing file -> 400
	req = buildMultipartPrintRequest(t, hs.URL+"/v1/printers/0300CA631305524/cloud-print", loginBody.AccessToken, "", nil, `{"title":"NoFile"}`)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 without file, got %d", resp.StatusCode)
	}

	// 3. Valid upload -> 200 and helper receives file + Studio options
	payload3mf := []byte("PK\x03\x04test-3mf-content")
	opts := `{"title":"Benchy","fileName":"benchy.gcode.3mf","plateIndex":1,"bedType":"textured_plate","useAms":true,"amsMapping":[1],"bedLeveling":true,"flowCali":false,"vibrationCali":true,"timelapse":false}`
	req = buildMultipartPrintRequest(t, hs.URL+"/v1/printers/0300CA631305524/cloud-print", loginBody.AccessToken, "benchy.gcode.3mf", payload3mf, opts)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(b))
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out["ok"] != true || out["serial"] != "0300CA631305524" || out["taskId"] != "555123" || out["projectId"] != "9001" {
		t.Fatalf("unexpected response: %+v", out)
	}

	copied, err := os.ReadFile(capturedFile)
	if err != nil {
		t.Fatalf("helper did not see temp file: %v", err)
	}
	if !bytes.Equal(copied, payload3mf) {
		t.Fatalf("uploaded 3mf bytes mismatch: got %q", string(copied))
	}

	inBytes, err := os.ReadFile(capturedIn)
	if err != nil {
		t.Fatal(err)
	}
	var hi cloudprint.HelperInput
	if err := json.Unmarshal(inBytes, &hi); err != nil {
		t.Fatal(err)
	}
	if hi.ProjectName != "Benchy" || hi.BedType != "textured_plate" || !hi.UseAMS || hi.AMSMapping != "[1]" || hi.FlowCali || !hi.VibrationCali {
		t.Fatalf("unexpected HelperInput: %+v", hi)
	}
	if !strings.Contains(hi.UserInfoJSON, `"uid":"42"`) || !strings.Contains(hi.UserInfoJSON, `"account":"u42@example.com"`) {
		t.Fatalf("unexpected UserInfoJSON: %s", hi.UserInfoJSON)
	}
}

func TestCloudPrintReturns501WhenHelperMissing(t *testing.T) {
	bambu, _ := fakeCloud(t)
	region := cloud.RegionIntl
	region.APIBaseURL = bambu.URL + "/v1/"
	region.MallAPIBaseURL = bambu.URL + "/mall"

	s := New(Config{
		Region:      region,
		Logger:      log.New(io.Discard, "", 0),
		PrintHelper: "/nonexistent/bambu-print-not-installed",
	})
	t.Cleanup(s.Close)
	hs := httptest.NewServer(s)
	t.Cleanup(hs.Close)

	loginReq, _ := http.NewRequest(http.MethodPost, hs.URL+"/v1/auth/login", strings.NewReader(`{"account":"u42@example.com","code":"123456"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginResp, err := http.DefaultClient.Do(loginReq)
	if err != nil {
		t.Fatal(err)
	}
	var loginBody struct {
		AccessToken string `json:"accessToken"`
	}
	_ = json.NewDecoder(loginResp.Body).Decode(&loginBody)
	loginResp.Body.Close()

	req := buildMultipartPrintRequest(t, hs.URL+"/v1/printers/0300CA631305524/cloud-print", loginBody.AccessToken, "part.gcode.3mf", []byte("PK"), "")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("expected 501 when helper missing, got %d", resp.StatusCode)
	}
}
