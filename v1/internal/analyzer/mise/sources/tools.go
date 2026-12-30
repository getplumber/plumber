package sources

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	"github.com/getplumber/plumber/v1/internal/check"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

type toolsInput struct {
	Configs         []sourcedConfig            `json:"configs"`
	LockfileSources map[string]sourcedLockfile `json:"lockfile_sources"`
	Unread          []string                   `json:"unread"`
	Running         []string                   `json:"running"`
	Config          toolsSettings              `json:"config"`
}

type toolsSettings struct {
	policyinput.Exemptions

	TrustedTools []string `json:"trusted_tools"`
}

func Tools(cfg configmise.Trust, exempt policyinput.Exemptions) check.Check {
	return check.New("tools", "mise.sources.tools", cfg, func(doc *document.Document) (any, error) {
		configs, lockfiles := sourced(doc)
		input := toolsInput{Configs: configs, LockfileSources: lockfiles, Unread: []string{}, Running: policyinput.List(doc.Running), Config: toolsSettings{
			Exemptions:   exempt,
			TrustedTools: policyinput.List(cfg.Trusted),
		}}
		for _, f := range doc.Unread {
			input.Unread = append(input.Unread, f.Path)
		}
		return input, nil
	}).WithNeeds(need.Configs, need.Lockfiles, need.LocalLockfiles)
}
