package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lordbagel42/bambu-rea/internal/store"
	"github.com/lordbagel42/bambu-rea/pkg/bambu/cloud"
	"github.com/lordbagel42/bambu-rea/pkg/bambu/mqtt"
	"github.com/lordbagel42/bambu-rea/pkg/bambu/telemetry"
	"go.opentelemetry.io/otel/attribute"
)

// mcpHandler serves the Model Context Protocol over streamable HTTP at /mcp.
// Clients authenticate with an API key as a bearer token; every tool then acts
// as the Bambu account behind that key. Sessions are stateless so a plain
// POST per call works through any proxy.
func (s *Server) mcpHandler() http.Handler {
	if s.store == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeErr(w, http.StatusNotImplemented, "MCP needs the account store (start bambu-api with -db)")
		})
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "bambu-api", Title: "Bambu Lab printers", Version: cloud.AppVersionName, WebsiteURL: s.cfg.PublicURL}, &mcp.ServerOptions{
		Instructions: "Tools act as the Bambu Lab account that owns the API key. Start with list_printers for serials, then printer_status for a decoded summary (state, progress, temperatures, fans, HMS alerts with descriptions, loaded filament). " +
			"To print: print_file takes a sliced .gcode.3mf (file_url or file_base64, for example from the orca-slicer app's slice + get3mf tools) and starts it like Bambu Studio's Print button; it refuses busy printers and nozzle-size mismatches. " +
			"Everyday controls are control_print (pause/resume/stop), set_temperature, set_fan, set_light, set_print_speed and clear_print_error. send_command, send_gcode and cloud_request are escape hatches for anything else. " +
			"Every tool that changes a printer acts on real hardware: only call one when the user asked for that change.",
	})
	s.addMCPTools(server)
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (result mcp.Result, err error) {
			tool := "protocol"
			if p, ok := req.GetParams().(*mcp.CallToolParamsRaw); ok {
				tool = "unknown"
				switch p.Name {
				case "whoami", "list_printers", "printer_status", "list_commands", "send_command", "send_gcode", "camera_snapshot", "print_history", "cloud_request",
					"print_file", "control_print", "set_temperature", "set_fan", "set_light", "set_print_speed", "clear_print_error":
					tool = p.Name
				}
			}
			ctx, finish := telemetry.Start(ctx, "mcp.request", attribute.String("bambu.mcp.tool", tool))
			defer func() {
				failure := err
				if r, ok := result.(*mcp.CallToolResult); ok && r.IsError {
					failure = errors.New("tool failed")
				}
				finish(failure)
			}()
			return next(ctx, method, req)
		}
	})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true})
	// print_file accepts a base64 file of up to 64 MiB; bound the request body.
	limited := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 96<<20)
		h.ServeHTTP(w, r)
	})
	return auth.RequireBearerToken(s.verifyMCPKey, nil)(limited)
}

// verifyMCPKey resolves an API key for the MCP transport.
func (s *Server) verifyMCPKey(ctx context.Context, token string, _ *http.Request) (info *auth.TokenInfo, resultErr error) {
	ctx, finish := telemetry.Start(ctx, "auth.mcp")
	defer func() { finish(resultErr) }()
	if !store.IsKey(token) {
		return nil, fmt.Errorf("%w: MCP requires an API key from /login, not a Bambu token", auth.ErrInvalidToken)
	}
	key, err := s.store.ResolveKey(ctx, token)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("%w: unknown API key", auth.ErrInvalidToken)
	}
	if err != nil {
		return nil, err
	}
	sess, err := s.store.Session(ctx, key.AccountUID)
	if errors.Is(err, store.ErrSignedOut) {
		return nil, fmt.Errorf("%w: account is signed out; log in again", auth.ErrInvalidToken)
	}
	if err != nil {
		return nil, err
	}
	exp := sess.TokenExpiresAt
	if exp.IsZero() || exp.After(time.Now().Add(24*time.Hour)) {
		// Keys have no expiry of their own; the transport only needs a bound.
		exp = time.Now().Add(24 * time.Hour)
	}
	return &auth.TokenInfo{UserID: key.AccountUID, Expiration: exp, Extra: map[string]any{"key": key.ID}}, nil
}

// mcpSession is the account session behind a tool call.
func (s *Server) mcpSession(ctx context.Context, req *mcp.CallToolRequest) (*principal, error) {
	if req.Extra == nil || req.Extra.TokenInfo == nil || req.Extra.TokenInfo.UserID == "" {
		return nil, errors.New("unauthenticated MCP request")
	}
	return s.sessionForAccount(ctx, req.Extra.TokenInfo.UserID)
}

func (s *Server) mcpPrinter(ctx context.Context, req *mcp.CallToolRequest, serial string) (*mqtt.Client, error) {
	if strings.TrimSpace(serial) == "" {
		return nil, errors.New("serial is required; call list_printers first")
	}
	sess, err := s.mcpSession(ctx, req)
	if err != nil {
		return nil, err
	}
	return sess.MQTT(ctx, s.cfg.Region)
}

func boolPtr(b bool) *bool { return &b }

type statusArgs struct {
	Serial  string `json:"serial" jsonschema:"printer serial number, from list_printers"`
	Refresh bool   `json:"refresh,omitempty" jsonschema:"ask the printer for a full report before answering"`
	Raw     bool   `json:"raw,omitempty" jsonschema:"return the full undecoded MQTT report instead of the summary"`
}

type commandsArgs struct {
	Module string `json:"module,omitempty" jsonschema:"only commands of this module (print, system, camera, upgrade, ...)"`
}

type commandArgs struct {
	Serial string         `json:"serial" jsonschema:"printer serial number"`
	Name   string         `json:"name" jsonschema:"command name from list_commands, e.g. Pause, Resume, Stop, SetFan, LedCtrl, PrintSpeed"`
	Params map[string]any `json:"params,omitempty" jsonschema:"command parameters keyed as list_commands describes"`
}

type gcodeArgs struct {
	Serial string `json:"serial" jsonschema:"printer serial number"`
	Gcode  string `json:"gcode" jsonschema:"G-code to run, one or more lines"`
}

type snapshotArgs struct {
	Serial string `json:"serial" jsonschema:"printer serial number"`
}

type historyArgs struct {
	Limit int `json:"limit,omitempty" jsonschema:"number of print tasks to return (default 20)"`
}

type cloudArgs struct {
	Method string            `json:"method" jsonschema:"HTTP method"`
	Path   string            `json:"path" jsonschema:"service path as in the Handy app, e.g. iot-service/api/user/bind or user-service/my/tasks"`
	Query  map[string]string `json:"query,omitempty" jsonschema:"query parameters"`
	Body   any               `json:"body,omitempty" jsonschema:"JSON body for POST/PUT/PATCH"`
}

func (s *Server) addMCPTools(server *mcp.Server) {
	readOnly := &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPtr(true)}
	mutating := &mcp.ToolAnnotations{DestructiveHint: boolPtr(true), OpenWorldHint: boolPtr(true)}

	mcp.AddTool(server, &mcp.Tool{Name: "whoami", Description: "Profile of the Bambu account this key belongs to.", Annotations: readOnly},
		func(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
			sess, err := s.mcpSession(ctx, req)
			if err != nil {
				return nil, nil, err
			}
			me, err := sess.cloud.GetUserServiceMyProfile(ctx, nil)
			return nil, me, err
		})

	mcp.AddTool(server, &mcp.Tool{Name: "list_printers", Description: "Printers bound to the account: serial, name, model, online flag, last print status and nozzle size.", Annotations: readOnly},
		func(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
			sess, err := s.mcpSession(ctx, req)
			if err != nil {
				return nil, nil, err
			}
			list, err := sess.cloud.GetIotServiceApiUserBind(ctx, nil)
			if err != nil {
				return nil, nil, err
			}
			// Omits LAN access codes, which unlock local control of each printer.
			return nil, summarizeBindList(list), nil
		})

	mcp.AddTool(server, &mcp.Tool{Name: "printer_status", Description: "Live printer state, decoded: state (IDLE, PREPARE, RUNNING, PAUSE, FINISH, FAILED) and stage, job progress, remaining minutes and layer, temperatures, fan percents, speed mode, lights, nozzle, HMS alerts with descriptions and wiki links, print error, and loaded AMS/external filament with tray_index values for print_file. raw=true returns the full MQTT report.", Annotations: readOnly},
		func(ctx context.Context, req *mcp.CallToolRequest, in statusArgs) (*mcp.CallToolResult, any, error) {
			c, err := s.mcpPrinter(ctx, req, in.Serial)
			if err != nil {
				return nil, nil, err
			}
			st, err := s.printerState(ctx, c, in.Serial, in.Refresh)
			if err != nil {
				return nil, nil, err
			}
			if in.Raw {
				return nil, map[string]any{"serial": st.Serial, "updatedAt": st.UpdatedAt, "print": st.Print}, nil
			}
			return nil, s.summarizePrinter(st), nil
		})

	mcp.AddTool(server, &mcp.Tool{Name: "list_commands", Description: "Catalog of printer commands (module, command, parameters) the Handy app can send; names are what send_command expects.", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
		func(_ context.Context, _ *mcp.CallToolRequest, in commandsArgs) (*mcp.CallToolResult, any, error) {
			type param struct {
				Key      string `json:"key"`
				Type     string `json:"type"`
				Optional bool   `json:"optional,omitempty"`
				Wire     string `json:"wire,omitempty"`
			}
			type entry struct {
				Name    string  `json:"name"`
				Module  string  `json:"module"`
				Command string  `json:"command"`
				Doc     string  `json:"doc,omitempty"`
				Params  []param `json:"params"`
			}
			var out []entry
			for i := range mqtt.Specs {
				sp := &mqtt.Specs[i]
				if in.Module != "" && !strings.EqualFold(sp.Module, in.Module) {
					continue
				}
				e := entry{Name: sp.Name, Module: sp.Module, Command: sp.Command, Doc: sp.Doc, Params: []param{}}
				for _, p := range sp.Params {
					if p.Const != nil || p.Derived != "" {
						continue
					}
					e.Params = append(e.Params, param{Key: p.Key, Type: p.Type, Optional: p.Optional, Wire: p.Wire})
				}
				out = append(out, e)
			}
			sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
			return nil, map[string]any{"commands": out}, nil
		})

	mcp.AddTool(server, &mcp.Tool{Name: "send_command", Description: "Send any catalogued command (list_commands) to a printer and wait for its reply, for things the dedicated tools don't cover (AMS, calibration, camera, options). Changes printer state: only use when the user explicitly asks.", Annotations: mutating},
		func(ctx context.Context, req *mcp.CallToolRequest, in commandArgs) (*mcp.CallToolResult, any, error) {
			spec, ok := mqtt.SpecByName(in.Name)
			if !ok {
				return nil, nil, fmt.Errorf("unknown command %q; see list_commands", in.Name)
			}
			params := in.Params
			if params == nil {
				params = map[string]any{}
			}
			cmd, err := mqtt.Build(spec, params)
			if err != nil {
				return nil, nil, err
			}
			c, err := s.mcpPrinter(ctx, req, in.Serial)
			if err != nil {
				return nil, nil, err
			}
			res, err := s.execCommand(ctx, c, in.Serial, cmd)
			if err != nil {
				return nil, nil, err
			}
			if res.failed() {
				return nil, nil, fmt.Errorf("printer rejected %s: result=%s reason=%s errno=%d err_code=%d", in.Name, res.Result, res.Reason, res.Errno, res.ErrCode)
			}
			return nil, res, nil
		})

	mcp.AddTool(server, &mcp.Tool{Name: "send_gcode", Description: "Run raw G-code on a printer (print/gcode_line). Changes printer state — only use when the user explicitly asks.", Annotations: mutating},
		func(ctx context.Context, req *mcp.CallToolRequest, in gcodeArgs) (*mcp.CallToolResult, any, error) {
			if strings.TrimSpace(in.Gcode) == "" {
				return nil, nil, errors.New("gcode is required")
			}
			c, err := s.mcpPrinter(ctx, req, in.Serial)
			if err != nil {
				return nil, nil, err
			}
			res, err := s.execCommand(ctx, c, in.Serial, mqtt.GcodeLine(mqtt.GcodeLineParams{Param: in.Gcode}))
			if err != nil {
				return nil, nil, err
			}
			if res.failed() {
				return nil, nil, fmt.Errorf("printer rejected the G-code: result=%s reason=%s errno=%d", res.Result, res.Reason, res.Errno)
			}
			return nil, res, nil
		})

	mcp.AddTool(server, &mcp.Tool{Name: "camera_snapshot", Description: "Current picture from the printer's camera (JPEG). Works for printers whose camera streams MJPEG (P1, A1 series); H.264 printers (X1, H2 series) need the /camera/stream endpoint instead.", Annotations: readOnly},
		func(ctx context.Context, req *mcp.CallToolRequest, in snapshotArgs) (*mcp.CallToolResult, any, error) {
			if strings.TrimSpace(in.Serial) == "" {
				return nil, nil, errors.New("serial is required; call list_printers first")
			}
			sess, err := s.mcpSession(ctx, req)
			if err != nil {
				return nil, nil, err
			}
			c, err := sess.MQTT(ctx, s.cfg.Region)
			if err != nil {
				return nil, nil, err
			}
			jpeg, err := s.cameraSnapshot(ctx, &cameraTarget{serial: in.Serial, mqtt: c, sess: sess}, "")
			if err != nil {
				return nil, nil, err
			}
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.ImageContent{MIMEType: "image/jpeg", Data: jpeg}}}, nil, nil
		})

	s.addMCPPrinterTools(server, mutating)

	mcp.AddTool(server, &mcp.Tool{Name: "print_history", Description: "Recent print jobs of the account (user-service/my/tasks): model, printer, status, timings, cost.", Annotations: readOnly},
		func(ctx context.Context, req *mcp.CallToolRequest, in historyArgs) (*mcp.CallToolResult, any, error) {
			sess, err := s.mcpSession(ctx, req)
			if err != nil {
				return nil, nil, err
			}
			limit := in.Limit
			if limit <= 0 {
				limit = 20
			}
			var raw []byte
			err = sess.cloud.Do(ctx, cloud.Request{Method: http.MethodGet, Path: "user-service/my/tasks", Query: url.Values{"limit": {fmt.Sprint(limit)}}}, &raw)
			if err != nil {
				return nil, nil, err
			}
			return nil, structuredObject(raw), nil
		})

	mcp.AddTool(server, &mcp.Tool{Name: "cloud_request", Description: "Call any Bambu cloud endpoint as the account, with the app's headers (see GET /v1/catalog/endpoints for the 396 known paths). Prefer the specific tools; non-GET methods change account state.", Annotations: &mcp.ToolAnnotations{OpenWorldHint: boolPtr(true)}},
		func(ctx context.Context, req *mcp.CallToolRequest, in cloudArgs) (*mcp.CallToolResult, any, error) {
			method := strings.ToUpper(strings.TrimSpace(in.Method))
			if method == "" {
				method = http.MethodGet
			}
			path, err := cleanCloudPath(strings.TrimSpace(in.Path))
			if err != nil {
				return nil, nil, err
			}
			if isLogoutPath(method, path) {
				// MCP callers are always API keys, which may not sign the account out.
				return nil, nil, errors.New("API keys cannot sign the account out")
			}
			sess, err := s.mcpSession(ctx, req)
			if err != nil {
				return nil, nil, err
			}
			q := url.Values{}
			for k, v := range in.Query {
				q.Set(k, v)
			}
			signed := false
			for _, ep := range cloud.Endpoints {
				if ep.Method == method && pathMatches(ep.Path, path) {
					signed = ep.Signed
					break
				}
			}
			var raw []byte
			err = sess.cloud.Do(ctx, cloud.Request{Method: method, Path: path, Query: q, Body: in.Body, Signed: signed}, &raw)
			if err != nil {
				var ae *cloud.APIError
				if errors.As(err, &ae) {
					failure := apiError{Error: ae.Message, Code: ae.Code}
					// Match REST's detail envelope without turning a failed call
					// into successful tool output. Only include the response body.
					if len(ae.Body) > 0 && json.Valid(ae.Body) {
						failure.Detail = json.RawMessage(ae.Body)
					}
					return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{
						&mcp.TextContent{Text: string(mustJSON(failure))},
					}}, nil, nil
				}
				return nil, nil, err
			}
			return nil, structuredObject(raw), nil
		})
}

// structuredObject shapes an upstream response body into a valid MCP
// structuredContent value, which the spec requires to be a JSON object. JSON
// objects pass through; arrays and scalars are wrapped as {"result": ...};
// empty or non-JSON bodies become {"ok": true, "body": "..."}.
func structuredObject(raw []byte) any {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		return map[string]any{"ok": true, "body": string(raw)}
	}
	if trimmed[0] == '{' {
		return json.RawMessage(trimmed)
	}
	return map[string]any{"result": json.RawMessage(trimmed)}
}
