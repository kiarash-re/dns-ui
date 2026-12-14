package store

import "encoding/json"

type AutomationGroup struct {
	Mode             string `json:"mode"`
	AllowExclude     bool   `json:"allow_exclude"`
	AllowAdd         bool   `json:"allow_add"`
	AllowMove        bool   `json:"allow_move"`
	Notify           bool   `json:"notify"`
	MinObservations  int    `json:"min_observations"`
	IntervalMinutes  int    `json:"interval_minutes"`
	WindowMinutes    int    `json:"window_minutes"`
	ValidMinutes     int    `json:"valid_minutes"`
	CooldownMinutes  int    `json:"cooldown_minutes"`
	TemporaryMinutes int    `json:"temporary_minutes"`
	HourlyLimit      int    `json:"hourly_limit"`
	ActiveLimit      int    `json:"active_limit"`
	PostCheckMinutes int    `json:"post_check_minutes"`
}
type AutomationConfig struct {
	Version           int64                      `json:"version"`
	Emergency         bool                       `json:"emergency"`
	GlobalHourlyLimit int                        `json:"global_hourly_limit"`
	ScanMinutes       int                        `json:"scan_minutes"`
	Default           AutomationGroup            `json:"default"`
	Groups            map[string]AutomationGroup `json:"groups"`
}
type AutomationObservation struct {
	ID            string          `json:"id"`
	Domain        string          `json:"domain"`
	ClientHash    string          `json:"client_hash"`
	Revision      string          `json:"revision"`
	Category      string          `json:"category"`
	Reason        string          `json:"reason"`
	GroupID       int64           `json:"group_id"`
	NodeID        int64           `json:"node_id"`
	Start         int64           `json:"start"`
	End           int64           `json:"end"`
	DNS           int64           `json:"dns"`
	Failed        int64           `json:"failed"`
	Completed     int64           `json:"completed"`
	Active        int64           `json:"active"`
	Layer         int             `json:"layer"`
	Usable        bool            `json:"usable"`
	Complete      bool            `json:"complete"`
	Contradiction bool            `json:"contradiction"`
	Evidence      json.RawMessage `json:"evidence"`
}
type AutomationRecord struct {
	PostCheckAt int64  `json:"post_check_at"`
	LastCommand string `json:"last_command,omitempty"`
	LastRequest string `json:"last_request,omitempty"`

	ID             string          `json:"id"`
	Domain         string          `json:"domain"`
	State          string          `json:"state"`
	Action         string          `json:"action"`
	Reason         string          `json:"reason"`
	Confidence     string          `json:"confidence"`
	Revision       string          `json:"revision"`
	Actor          string          `json:"actor"`
	OperationID    string          `json:"operation_id"`
	RollbackID     string          `json:"rollback_id"`
	ClientHash     string          `json:"client_hash"`
	Version        int64           `json:"version"`
	ConfigVersion  int64           `json:"config_version"`
	GroupID        int64           `json:"group_id"`
	NodeID         int64           `json:"node_id"`
	TargetGroupID  int64           `json:"target_group_id"`
	FirstSeen      int64           `json:"first_seen"`
	LastSeen       int64           `json:"last_seen"`
	CreatedAt      int64           `json:"created_at"`
	UpdatedAt      int64           `json:"updated_at"`
	ValidUntil     int64           `json:"valid_until"`
	AppliedAt      int64           `json:"applied_at"`
	ExpiresAt      int64           `json:"expires_at"`
	RetryAt        int64           `json:"retry_at"`
	CheckedAt      int64           `json:"checked_at"`
	NotifiedAt     int64           `json:"notified_at"`
	NotifyAt       int64           `json:"notify_at"`
	Observations   int             `json:"observations"`
	Attempts       int             `json:"attempts"`
	NotifyAttempts int             `json:"notify_attempts"`
	AutoEligible   bool            `json:"auto_eligible"`
	Owned          bool            `json:"owned"`
	Evidence       json.RawMessage `json:"evidence"`
	Preview        json.RawMessage `json:"preview"`
	Result         json.RawMessage `json:"result"`
}
type AutomationQuery struct {
	AfterID string `json:"-"`
	Kind    string `json:"kind"`
	Domain  string `json:"domain"`
	State   string `json:"state"`
	GroupID int64  `json:"group_id"`
	NodeID  int64  `json:"node_id"`
	Limit   int    `json:"limit"`
	Offset  int    `json:"offset"`
}
type AutomationStatus struct {
	LastEvaluation  int64 `json:"last_evaluation"`
	Evaluations     int64 `json:"evaluations"`
	Recommendations int64 `json:"recommendations"`
	Suppressed      int64 `json:"suppressed"`
	Rejected        int64 `json:"rejected"`
	Pending         int64 `json:"pending"`
	Active          int64 `json:"active"`
	Applied         int64 `json:"applied"`
	Partial         int64 `json:"partial"`
	Failed          int64 `json:"failed"`
	Rollbacks       int64 `json:"rollbacks"`
	Expired         int64 `json:"expired"`
	Retries         int64 `json:"retries"`
	Healthy         bool  `json:"healthy"`
}
