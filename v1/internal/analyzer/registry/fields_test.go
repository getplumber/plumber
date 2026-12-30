package registry

import (
	"testing"

	"github.com/stretchr/testify/require"

	githubdocument "github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	gitlabdocument "github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	gitlabmodel "github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	misedocument "github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/config"
	"github.com/getplumber/plumber/v1/internal/config/configtest"
	"github.com/getplumber/plumber/v1/internal/policy/policytest"
)

func TestPoliciesReadInputFields(t *testing.T) {
	t.Parallel()
	others := map[string][]string{
		"github.repository.protection.tags":            {"push", "release"},
		"github.workflow.triggers.untrusted_artifacts": {"run_id"},
		"github.workflow.run.unverified_scripts":       {"scope"},
		"github.workflow.runners.authorized_runners":   {"scripts"},
	}
	documents := map[string]any{
		"github": &githubdocument.Document{},
		"gitlab": &gitlabdocument.Document{CI: &gitlabmodel.Config{}},
		"mise":   &misedocument.Document{},
	}
	cfg := configtest.EnableAll(config.Default())
	for _, a := range Build(cfg) {
		for _, c := range a.Controls() {
			for _, ck := range c.Checks {
				t.Run(ck.Policy, func(t *testing.T) {
					t.Parallel()
					input, err := ck.Input(documents[a.Name()])
					require.NoError(t, err)
					policytest.AssertFields(t, ck.Policy+".deny", input, others[ck.Policy]...)
				})
			}
		}
	}
}
