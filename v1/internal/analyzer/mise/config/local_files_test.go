package config

import (
	"testing"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/misetest"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	"github.com/getplumber/plumber/v1/internal/config/control"
)

func TestLocalFiles(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		doc  document.Document
		want string
	}{
		{
			name: "nothing",
			want: `{"local_configs": [], "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"]}}`,
		},
		{
			name: "the committed ones",
			doc:  document.Document{LocalConfigs: []string{"mise.local.toml"}},
			want: `{"local_configs": ["mise.local.toml"], "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"]}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			misetest.Input(t, LocalFiles(control.Toggle{}, policyinput.Exemptions{Packages: []string{"jq"}, Paths: []string{"a/**"}}), &tt.doc, tt.want)
		})
	}
}
