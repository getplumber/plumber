package sources

import (
	"testing"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/misetest"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

func TestReplacements(t *testing.T) {
	t.Parallel()
	c := misetest.Config("mise.toml")
	c.Settings.URLReplacements = []model.URLReplacement{{From: "from", To: "to", Line: 7}}
	doc := &document.Document{Configs: []*document.Config{c, misetest.Config("a/mise.toml"), misetest.Unread("b/mise.toml")}}
	misetest.Input(t, Replacements(configmise.Trust{Trusted: []string{"r"}}, policyinput.Exemptions{Packages: []string{"jq"}, Paths: []string{"a/**"}}), doc, `{"configs": [
		{"path": "mise.toml", "url_replacements": [{"from": "from", "to": "to", "line": 7}]}, {"path": "a/mise.toml", "url_replacements": []}
	], "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"], "trusted": ["r"]}}`)
}
