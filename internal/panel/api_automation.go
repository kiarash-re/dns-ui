package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/Sir-MmD/dns-ui/internal/mcp"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func automationActor(a *store.Admin) string {
	if a == nil {
		return "admin:unknown"
	}
	return "admin:" + a.Username
}

func (w *webServer) automationAPI(command string) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		admin := reqAdmin(r)
		if !isSuperadmin(admin) {
			writeErr(rw, http.StatusForbidden, "superadmin required")
			return
		}
		req := AutomationRequest{Command: command}
		if r.Method == http.MethodGet {
			v := r.URL.Query()
			req.ID = v.Get("id")
			req.Query = store.AutomationQuery{Domain: v.Get("domain"), State: v.Get("state")}
			for _, field := range []struct {
				name string
				dest *int64
			}{{"group_id", &req.Query.GroupID}, {"node_id", &req.Query.NodeID}} {
				if s := v.Get(field.name); s != "" {
					n, err := strconv.ParseInt(s, 10, 64)
					if err != nil || n < 0 {
						writeErr(rw, 400, "invalid "+field.name)
						return
					}
					*field.dest = n
				}
			}
			for _, field := range []struct {
				name string
				dest *int
			}{{"limit", &req.Query.Limit}, {"offset", &req.Query.Offset}} {
				if s := v.Get(field.name); s != "" {
					n, err := strconv.Atoi(s)
					if err != nil || n < 0 {
						writeErr(rw, 400, "invalid "+field.name)
						return
					}
					*field.dest = n
				}
			}
		} else {
			if err := readJSON(r, &req); err != nil {
				writeErr(rw, 400, err.Error())
				return
			}
			req.Command = command
		}
		res, err := w.p.Automation(r.Context(), automationActor(admin), req)
		if err != nil {
			code, public := automationError(err)
			writeErr(rw, code, public.Error())
			return
		}
		if r.Method != http.MethodGet && command != "preview" {
			w.audit(r, "change", "Automation "+command, fmt.Sprintf("id=%s", req.ID), "ok")
		}
		writeJSON(rw, res)
	}
}

func (w *webServer) registerAutomationMCP(s *mcp.Server, admin *store.Admin) {
	if !isSuperadmin(admin) {
		return
	}
	queryProps := map[string]any{
		"domain": map[string]any{"type": "string"}, "state": map[string]any{"type": "string"},
		"group_id": map[string]any{"type": "integer", "minimum": 0}, "node_id": map[string]any{"type": "integer", "minimum": 0},
		"limit": map[string]any{"type": "integer", "minimum": 0}, "offset": map[string]any{"type": "integer", "minimum": 0},
	}
	for _, command := range []string{"config", "status", "recommendations", "detail", "active", "history", "configure", "disable", "evaluate", "preview", "approve", "reject", "dismiss", "restore", "retry", "rollback"} {
		command := command
		readOnly := command == "config" || command == "status" || command == "recommendations" || command == "detail" || command == "active" || command == "history" || command == "preview"
		props := map[string]any{}
		switch command {
		case "recommendations", "active", "history":
			for k, v := range queryProps {
				props[k] = v
			}
		case "detail":
			props["id"] = map[string]any{"type": "string"}
		case "configure":
			props["config"] = automationConfigSchema()
		case "evaluate":
			props["query"] = schema(queryProps)
		case "preview", "approve", "reject", "dismiss", "restore", "retry", "rollback":
			props["id"] = map[string]any{"type": "string"}
			props["version"] = map[string]any{"type": "integer"}
			props["operation_id"] = map[string]any{"type": "string"}
			props["expected_revision"] = map[string]any{"type": "string"}
		}
		required := map[string][]string{"configure": {"config"}, "detail": {"id"}, "preview": {"id"}, "approve": {"id", "version", "operation_id", "expected_revision"}, "rollback": {"id", "version", "operation_id", "expected_revision"}, "reject": {"id", "version", "operation_id"}, "dismiss": {"id", "version", "operation_id"}, "restore": {"id", "version", "operation_id"}, "retry": {"id", "version", "operation_id"}}
		s.RegisterTool(mcp.Tool{Name: "automation_" + command, Description: "Controlled automation: " + command + ".", ReadOnly: readOnly, Annotations: mcp.ToolAnnotations{ReadOnlyHint: readOnly, IdempotentHint: readOnly}, InputSchema: schema(props, required[command]...), Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			req := AutomationRequest{}
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &req); err != nil {
					return nil, errors.New("validation: invalid automation parameters")
				}
			}
			if command == "recommendations" || command == "active" || command == "history" {
				if err := json.Unmarshal(raw, &req.Query); err != nil {
					return nil, errors.New("validation: invalid automation parameters")
				}
			}
			req.Command = command
			res, err := w.p.Automation(ctx, automationActor(admin), req)
			if err != nil {
				_, public := automationError(err)
				return nil, public
			}
			return res, nil
		}})
	}
}

func automationConfigSchema() map[string]any {
	integer := func(lo, hi int) map[string]any {
		return map[string]any{"type": "integer", "minimum": lo, "maximum": hi}
	}
	group := map[string]any{"mode": map[string]any{"type": "string", "enum": []string{"off", "observe", "dry_run", "manual", "auto"}}}
	for _, k := range []string{"allow_exclude", "allow_add", "allow_move", "notify"} {
		group[k] = map[string]any{"type": "boolean"}
	}
	for k, bounds := range map[string][2]int{"min_observations": {3, 100}, "interval_minutes": {5, 1440}, "window_minutes": {30, 10080}, "valid_minutes": {1, 10080}, "cooldown_minutes": {1, 525600}, "temporary_minutes": {1, 10080}, "hourly_limit": {1, 1000}, "active_limit": {1, 1000}, "post_check_minutes": {1, 10080}} {
		group[k] = integer(bounds[0], bounds[1])
	}
	var keys []string
	for k := range group {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	g := schema(group, keys...)
	return schema(map[string]any{"version": map[string]any{"type": "integer", "minimum": 0}, "emergency": map[string]any{"type": "boolean"}, "global_hourly_limit": integer(1, 1000), "scan_minutes": integer(1, 1440), "default": g, "groups": map[string]any{"type": "object", "additionalProperties": g, "propertyNames": map[string]any{"pattern": "^[1-9][0-9]*$"}}}, "version", "emergency", "global_hourly_limit", "scan_minutes", "default", "groups")
}

func automationError(err error) (int, error) {
	switch {
	case errors.Is(err, store.ErrSettingConflict):
		return 409, errors.New("conflict: automation state has changed")
	case errors.Is(err, store.ErrNotFound):
		return 404, errors.New("not_found: automation record unavailable")
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return 503, errors.New("unavailable: automation request interrupted")
	}
	for _, prefix := range []string{"invalid ", "missing ", "unknown ", "configuration required", "record id required", "unsupported automation"} {
		if strings.HasPrefix(err.Error(), prefix) {
			return 400, fmt.Errorf("validation: %w", err)
		}
	}
	return 500, errors.New("internal: automation operation failed")
}
