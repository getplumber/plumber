// Package catalog describes the issue codes: their severity, texts and labels.
package catalog

import "slices"

const (
	AnalyzerGitHub = "github"
	AnalyzerGitLab = "gitlab"
	AnalyzerMise   = "mise"

	SeverityInfo     = "info"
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
	Analyzer    string  `json:"analyzer"`
	Description string  `json:"description"`
	Issues      []Issue `json:"issues"`
}

func (c Control) Path() string {
	return c.Analyzer + "." + c.Name
}

type Issue struct {
	Code              string `json:"code"`
	OldCode           string `json:"oldCode,omitempty"`
	Setting           string `json:"setting"`
	RequiresTier      string `json:"requiresTier,omitempty"`
	Severity          string `json:"severity"`
	Convention        bool   `json:"convention,omitempty"`
	Title             string `json:"title"`
	Fix               string `json:"fix"`
	OWASP             string `json:"owasp,omitempty"`
	CWE               string `json:"cwe,omitempty"`
	Description       string `json:"description"`
	Remediation       string `json:"remediation"`
	NestedRemediation string `json:"nestedRemediation,omitempty"`
	DocURL            string `json:"docUrl"`
	Role              string `json:"role"`
	EntryKind         string `json:"entryKind,omitempty"`
}

func (i Issue) Labels() []string {
	return slices.DeleteFunc([]string{i.OWASP, i.CWE}, func(id string) bool { return id == "" })
}
