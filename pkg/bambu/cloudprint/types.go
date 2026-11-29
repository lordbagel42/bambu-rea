// Package cloudprint runs Bambu Studio's closed-source libbambu_networking.so
// in a short-lived bambu-print helper process to upload sliced .gcode.3mf files
// and submit Studio-signed cloud print tasks (POST /v1/user-service/my/task).
package cloudprint

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// PluginVersion is the Bambu Studio network plugin release the C++ ABI in
// cmd/bambu-print is compiled against.
const (
	PluginVersion   = "02.08.04.60"
	PluginABIPrefix = "02.08.04"
)

// UserSession carries the Bambu account credentials injected into
// bambu_network_change_user.
type UserSession struct {
	Token        string `json:"token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	UID          string `json:"uid"`
	Name         string `json:"name,omitempty"`
	Account      string `json:"account,omitempty"`
	Avatar       string `json:"avatar,omitempty"`
}

// ChangeUserEnvelope formats the JSON string accepted by
// bambu_network_change_user. Stock libbambu_networking.so requires string
// values for expires_in and refresh_expires_in plus a non-empty user object.
func (u UserSession) ChangeUserEnvelope() (string, error) {
	if strings.TrimSpace(u.Token) == "" {
		return "", fmt.Errorf("cloudprint: missing access token")
	}
	if strings.TrimSpace(u.UID) == "" {
		return "", fmt.Errorf("cloudprint: missing user uid")
	}
	refresh := u.RefreshToken
	if refresh == "" {
		refresh = u.Token
	}
	name := u.Name
	if name == "" {
		name = u.Account
	}
	if name == "" {
		name = "user_" + u.UID
	}
	env := map[string]any{
		"data": map[string]any{
			"token":              u.Token,
			"refresh_token":      refresh,
			"expires_in":         "31536000",
			"refresh_expires_in": "31536000",
			"user": map[string]any{
				"uid":      u.UID,
				"name":     name,
				"account":  u.Account,
				"avatar":   u.Avatar,
				"nickname": name,
			},
		},
	}
	b, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// Request describes one cloud print job passed to bambu-print on stdin.
type Request struct {
	Serial  string      `json:"serial"`
	Country string      `json:"country,omitempty"` // "US" or "CN"
	User    UserSession `json:"user"`

	// FilePath is the path to the sliced .gcode.3mf on disk.
	// ConfigPath defaults to FilePath when empty.
	FilePath   string `json:"file_path"`
	ConfigPath string `json:"config_path,omitempty"`

	Title      string `json:"title,omitempty"`
	TaskName   string `json:"task_name,omitempty"`
	PlateIndex int    `json:"plate_index,omitempty"`
	BedType    string `json:"bed_type,omitempty"`

	UseAMS     bool  `json:"use_ams"`
	AMSMapping []int `json:"ams_mapping,omitempty"`
	// Optional raw JSON overrides passed straight through to BBL::PrintParams.
	AMSMappingJSON  string `json:"ams_mapping_json,omitempty"`
	AMSMapping2JSON string `json:"ams_mapping2_json,omitempty"`
	AMSDetailJSON   string `json:"ams_detail_json,omitempty"`
	NozzlesInfoJSON string `json:"nozzles_info_json,omitempty"`
	NozzleMapJSON   string `json:"nozzle_mapping_json,omitempty"`

	BedLeveling          bool `json:"bed_leveling"`
	FlowCali             bool `json:"flow_cali"`
	VibrationCali        bool `json:"vibration_cali"`
	LayerInspect         bool `json:"layer_inspect"`
	Timelapse            bool `json:"timelapse"`
	TimelapseUseInternal bool `json:"timelapse_use_internal,omitempty"`

	// Optional integer calibration policies (-1/0/1/2); derived from booleans when nil.
	AutoBedLeveling *int `json:"auto_bed_leveling,omitempty"`
	AutoFlowCali    *int `json:"auto_flow_cali,omitempty"`
	AutoOffsetCali  *int `json:"auto_offset_cali,omitempty"`

	// Timeouts in milliseconds (zero uses helper defaults).
	ConnectTimeoutMs int `json:"connect_timeout_ms,omitempty"`
	CertSettleMs     int `json:"cert_settle_ms,omitempty"`
	PrintTimeoutMs   int `json:"print_timeout_ms,omitempty"`
}

// HelperInput is the concrete JSON payload written to bambu-print's stdin.
type HelperInput struct {
	UserInfoJSON         string `json:"user_info_json"`
	Country              string `json:"country"`
	ClientVersion        string `json:"client_version"`
	Serial               string `json:"serial"`
	FilePath             string `json:"file_path"`
	ConfigPath           string `json:"config_path"`
	ProjectName          string `json:"project_name"`
	TaskName             string `json:"task_name"`
	PlateIndex           int    `json:"plate_index"`
	BedType              string `json:"bed_type"`
	UseAMS               bool   `json:"use_ams"`
	AMSMapping           string `json:"ams_mapping"`
	AMSMapping2          string `json:"ams_mapping2"`
	AMSMappingInfo       string `json:"ams_mapping_info,omitempty"`
	NozzlesInfo          string `json:"nozzles_info,omitempty"`
	NozzleMapping        string `json:"nozzle_mapping,omitempty"`
	BedLeveling          bool   `json:"bed_leveling"`
	FlowCali             bool   `json:"flow_cali"`
	VibrationCali        bool   `json:"vibration_cali"`
	LayerInspect         bool   `json:"layer_inspect"`
	RecordTimelapse      bool   `json:"record_timelapse"`
	TimelapseUseInternal bool   `json:"timelapse_use_internal"`
	AutoBedLeveling      int    `json:"auto_bed_leveling"`
	AutoFlowCali         int    `json:"auto_flow_cali"`
	AutoOffsetCali       int    `json:"auto_offset_cali"`
	ConnectTimeoutMs     int    `json:"connect_timeout_ms,omitempty"`
	CertSettleMs         int    `json:"cert_settle_ms,omitempty"`
	PrintTimeoutMs       int    `json:"print_timeout_ms,omitempty"`
}

// Event is one NDJSON progress or status line emitted on bambu-print's stdout.
type Event struct {
	Type          string          `json:"type"` // "stage" | "wait" | "info" | "result"
	Stage         int             `json:"stage,omitempty"`
	StageName     string          `json:"stage_name,omitempty"`
	Code          int             `json:"code,omitempty"`
	Message       string          `json:"message,omitempty"`
	OK            bool            `json:"ok,omitempty"`
	RC            int             `json:"rc,omitempty"`
	PluginVersion string          `json:"plugin_version,omitempty"`
	JobInfo       json.RawMessage `json:"job_info,omitempty"`
	Error         string          `json:"error,omitempty"`
}

// Result is returned by Run when the cloud print task was submitted.
type Result struct {
	Serial        string          `json:"serial"`
	TaskID        string          `json:"taskId,omitempty"`
	JobID         string          `json:"jobId,omitempty"`
	ProjectID     string          `json:"projectId,omitempty"`
	ProfileID     string          `json:"profileId,omitempty"`
	PluginVersion string          `json:"pluginVersion,omitempty"`
	JobInfo       json.RawMessage `json:"jobInfo,omitempty"`
	Result        string          `json:"result"`
}

type amsSlot2 struct {
	AMSID  int `json:"ams_id"`
	SlotID int `json:"slot_id"`
}

// BuildAMSMapping formats BBL::PrintParams.ams_mapping and ams_mapping2 in the
// snake_case wire format expected by libbambu_networking.so (the plugin
// re-keys ams_mapping2 to camelCase when building POST /v1/user-service/my/task).
func BuildAMSMapping(useAMS bool, mapping []int) (amsMapping, amsMapping2 string) {
	slots := mapping
	if !useAMS {
		if len(slots) == 0 {
			slots = []int{254}
		}
	} else if len(slots) == 0 {
		slots = []int{0}
	}
	m2 := make([]amsSlot2, 0, len(slots))
	for _, s := range slots {
		switch {
		case s == 254 || s == 255:
			m2 = append(m2, amsSlot2{AMSID: 255, SlotID: 0})
		case s < 0:
			m2 = append(m2, amsSlot2{AMSID: 255, SlotID: 255})
		default:
			m2 = append(m2, amsSlot2{AMSID: s / 4, SlotID: s % 4})
		}
	}
	b1, _ := json.Marshal(slots)
	b2, _ := json.Marshal(m2)
	return string(b1), string(b2)
}

func extractJobIDs(raw json.RawMessage) (taskID, jobID, projectID, profileID string) {
	if len(raw) == 0 {
		return
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return
	}
	asStr := func(keys ...string) string {
		for _, k := range keys {
			v, ok := m[k]
			if !ok || v == nil {
				continue
			}
			switch x := v.(type) {
			case string:
				if s := strings.TrimSpace(x); s != "" && s != "0" {
					return s
				}
			case float64:
				if x != 0 {
					return strconv.FormatInt(int64(x), 10)
				}
			}
		}
		return ""
	}
	jobID = asStr("job_id", "jobId")
	taskID = asStr("task_id", "taskId", "id")
	if taskID == "" {
		taskID = jobID
	}
	projectID = asStr("project_id", "projectId")
	profileID = asStr("profile_id", "profileId")
	return
}
