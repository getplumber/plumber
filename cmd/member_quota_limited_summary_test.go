package cmd

import (
	"testing"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/control"
	"github.com/getplumber/plumber/gitlab"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/provider"
)

const quotaTitle = "Number of project members must respect a quota"

func quotaSummaryFor(t *testing.T, result *control.AnalysisResult) (controlSummary, findingGroup) {
	t.Helper()
	pc := &configuration.PlumberConfig{Version: "2.0", GitLab: &configuration.ProviderConfig{Controls: configuration.ControlsConfig{
		NumberOfProjectMembersMustRespectQuota: &configuration.ProjectMemberQuotaControlConfig{Enabled: boolPtr(true), OwnerMax: intPtr(3)},
		CicdVariablesMustBeMasked:              &configuration.EnabledOnlyControlConfig{Enabled: boolPtr(true)},
	}}}
	controls, groups := buildProviderControlSummariesAndGroups(&provider.GitLabProvider{}, result, pc, false, nil, nil, false)
	var cs controlSummary
	var g findingGroup
	for _, c := range controls {
		if c.name == quotaTitle {
			cs = c
		}
	}
	for _, x := range groups {
		if x.Title == quotaTitle {
			g = x
		}
	}
	return cs, g
}

func intPtr(i int) *int { return &i }

// With an INVALID CI file (CiValid false, CiMissing false) every control used
// to be listed as skipped, so the member quota finding that the limited path
// now produces never reached the terminal. The control whose verdict was
// decided off the pipeline is listed with its finding; another control stays
// skipped, as before.
func TestMemberQuotaShowsInSummaryWithInvalidCI(t *testing.T) {
	result := &control.AnalysisResult{
		CiValid: false, CiMissing: false,
		MembersData: &gitlab.GitlabMembersAnalysisData{Known: true, Counts: gitlab.MemberCounts{Owners: 5, Total: 5}},
		Findings: []opaengine.Finding{{Code: "ISSUE-507", Data: map[string]any{
			"role": "owner", "currentCount": 5, "authorizedMax": 3,
		}}},
	}
	cs, g := quotaSummaryFor(t, result)
	if cs.skipped || g.Skipped {
		t.Fatalf("the member quota control was decided on the limited path and must not be listed as skipped")
	}
	if cs.issues != 1 || len(g.Findings) != 1 {
		t.Errorf("want the finding listed, got issues=%d findings=%d", cs.issues, len(g.Findings))
	}

	pc := &configuration.PlumberConfig{Version: "2.0", GitLab: &configuration.ProviderConfig{Controls: configuration.ControlsConfig{
		CicdVariablesMustBeMasked: &configuration.EnabledOnlyControlConfig{Enabled: boolPtr(true)},
	}}}
	_, groups := buildProviderControlSummariesAndGroups(&provider.GitLabProvider{}, result, pc, false, nil, nil, false)
	for _, x := range groups {
		if x.Title == "CI/CD variables must be masked" && !x.Skipped {
			t.Errorf("a control not decided on the limited path stays skipped on an invalid CI file")
		}
	}
}

// Same invalid-CI run, counts never read and nothing marked: stays skipped.
func TestMemberQuotaStaysSkippedWhenNotDecidedOnInvalidCI(t *testing.T) {
	_, g := quotaSummaryFor(t, &control.AnalysisResult{CiValid: false, CiMissing: false})
	if !g.Skipped {
		t.Errorf("with no data read and no mark, the control stays skipped on an invalid CI file")
	}
}

// Missing CI file: not skipped before either; the finding is listed.
func TestMemberQuotaShowsInSummaryWithMissingCI(t *testing.T) {
	result := &control.AnalysisResult{
		CiValid: true, CiMissing: true,
		MembersData: &gitlab.GitlabMembersAnalysisData{Known: true},
		Findings:    []opaengine.Finding{{Code: "ISSUE-507", Data: map[string]any{"role": "owner", "currentCount": 5, "authorizedMax": 3}}},
	}
	cs, g := quotaSummaryFor(t, result)
	if cs.skipped || g.Skipped || cs.issues != 1 {
		t.Errorf("want listed with its finding, got skipped=%v/%v issues=%d", cs.skipped, g.Skipped, cs.issues)
	}
}

// The control carries a not-evaluable reason and its counts were never read
// (the limited path marks it): its row is a decided row, not a skipped one,
// for both a failed collection and a missing bound.
func TestMemberQuotaMarkedNotEvaluableIsNotSkippedOnInvalidCI(t *testing.T) {
	for _, reason := range []string{control.ReasonCollectionFailed, control.ReasonConfigRequired} {
		t.Run(reason, func(t *testing.T) {
			result := &control.AnalysisResult{
				CiValid: false, CiMissing: false,
				NotEvaluable: map[string]string{"numberOfProjectMembersMustRespectQuota": reason},
			}
			cs, g := quotaSummaryFor(t, result)
			if cs.skipped || g.Skipped {
				t.Errorf("a marked control must not be listed as skipped, got skipped=%v/%v", cs.skipped, g.Skipped)
			}
		})
	}
}
