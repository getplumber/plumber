package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	gitlabneed "github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

func TestRightsOf(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		control string
		want    Rights
	}{
		{
			name:    "a right for some checks only",
			control: "gitlab.project.merge_request",
			want: Rights{Needed: []Right{
				{Right: gitlabneed.Reporter, Checks: []string{"approval_coverage", "merge_settings", "minimum_approvals"}},
				{Right: gitlabneed.Maintainer, Checks: []string{"approval_settings"}},
			}},
		},
		{
			name:    "an optional right",
			control: "github.workflow.run",
			want: Rights{
				Needed:   []Right{{Right: need.ReadContents, Checks: []string{"env_injection", "script_injection", "unverified_scripts"}}},
				Optional: []Right{{Right: need.ReadActions, Checks: []string{"env_injection", "script_injection"}}},
			},
		},
		{
			name:    "a right that a public repository needs too",
			control: "github.repository.protection",
			want: Rights{Needed: []Right{
				{Right: need.ReadProtections, Checks: []string{"branches"}},
				{Right: need.ReadContents, Checks: []string{"tags"}},
			}},
		},
		{
			name:    "a check that reads nothing by default",
			control: "gitlab.project.members",
			want:    Rights{Needed: []Right{{Right: gitlabneed.Reporter, Checks: []string{"quota"}}}},
		},
		{name: "an analyzer without rights", control: "mise.tasks"},
		{name: "unknown control", control: "gitlab.ci"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, RightsOf(tt.control))
		})
	}
}

func TestRightsFor(t *testing.T) {
	t.Parallel()
	rights := RightsOf("github.workflow.run")
	tests := []struct {
		name  string
		check string
		want  Rights
	}{
		{
			name:  "a needed and an optional right",
			check: "script_injection",
			want: Rights{
				Needed:   []Right{{Right: need.ReadContents, Checks: []string{"script_injection"}}},
				Optional: []Right{{Right: need.ReadActions, Checks: []string{"script_injection"}}},
			},
		},
		{
			name:  "a needed right only",
			check: "unverified_scripts",
			want:  Rights{Needed: []Right{{Right: need.ReadContents, Checks: []string{"unverified_scripts"}}}},
		},
		{name: "unknown check", check: "x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, rights.For(tt.check))
		})
	}
}

func TestEveryRead(t *testing.T) {
	t.Parallel()
	for _, a := range Build(everyRead()) {
		if a.Name() == "mise" {
			continue
		}
		for _, c := range a.Controls() {
			for _, ck := range c.OffWithAnalyzer().Off {
				t.Run(a.Name()+"."+ck.Check, func(t *testing.T) {
					t.Parallel()
					assert.NotEmpty(t, ck.Needs)
					for _, n := range ck.Needs {
						assert.NotEmpty(t, n.Right.Name, "the need %q names no right", n.Name)
					}
				})
			}
		}
	}
}

func TestRightsOfControl(t *testing.T) {
	t.Parallel()
	low, high := check.Right{Name: "low", EveryRun: true}, check.Right{Name: "high"}
	tests := []struct {
		name  string
		needs []check.Need
		want  Rights
	}{
		{name: "no need"},
		{name: "a right once for a check", needs: []check.Need{{Right: low}, {Right: low}}, want: Rights{Needed: []Right{{Right: low, Checks: []string{"b"}}}}},
		{name: "an optional right that is needed too", needs: []check.Need{{Right: high, Optional: true}, {Right: high}}, want: Rights{Needed: []Right{{Right: high, Checks: []string{"b"}}}}},
		{name: "an optional right that every run has", needs: []check.Need{{Right: high}, {Right: low, Optional: true}}, want: Rights{Needed: []Right{{Right: high, Checks: []string{"b"}}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := check.New("b", "", setting.Toggle{}, func(any) (any, error) { return struct{}{}, nil }).WithNeeds(tt.needs...)
			assert.Equal(t, tt.want, rightsOf(check.NewControl("a", setting.Toggle{}, ck)))
		})
	}
}
