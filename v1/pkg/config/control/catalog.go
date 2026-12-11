package control

const (
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"

	RoleEntry     = "entry"
	RolePrivilege = "privilege"
	RoleGate      = "gate"
	RoleHygiene   = "hygiene"

	EntryPRTarget            = "pr_target"
	EntryUntrustedExpression = "untrusted_expression"
	EntryMutableDependency   = "mutable_dependency"
	EntryPoisonedCache       = "poisoned_cache"

	TierPremium  = "premium"
	TierUltimate = "ultimate"
)

type Control struct {
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Checks      []Check `json:"checks"`
}

type Check struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Title        string   `json:"title"`
	Description  string   `json:"description"`
	Providers    []string `json:"providers"`
	RequiresTier string   `json:"requiresTier,omitempty"`
	Issues       []Issue  `json:"issues"`
}

type Issue struct {
	Code        string `json:"code"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Remediation string `json:"remediation"`
	DocURL      string `json:"docUrl"`
	Role        string `json:"role"`
	EntryKind   string `json:"entryKind,omitempty"`
}
