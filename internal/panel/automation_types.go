package panel

import "github.com/Sir-MmD/dns-ui/internal/store"

type AutomationRequest struct {
	Command          string                  `json:"command"`
	ID               string                  `json:"id"`
	OperationID      string                  `json:"operation_id"`
	ExpectedRevision string                  `json:"expected_revision"`
	Version          int64                   `json:"version"`
	Query            store.AutomationQuery   `json:"query"`
	Config           *store.AutomationConfig `json:"config"`
}
type AutomationResponse struct {
	Config  *store.AutomationConfig  `json:"config"`
	Status  *store.AutomationStatus  `json:"status"`
	Record  *store.AutomationRecord  `json:"record"`
	Preview *DiscoveryReviewResult   `json:"preview"`
	Items   []store.AutomationRecord `json:"items"`
	Total   int                      `json:"total"`
}
