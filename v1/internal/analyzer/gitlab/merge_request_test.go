package gitlab

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

const (
	approvalRulesPath    = "/api/v4/projects/1/approval_rules?page=1&per_page=100"
	approvalSettingsPath = "/api/v4/projects/1/approvals"
)

func TestReaderApprovalRules(t *testing.T) {
	t.Parallel()
	type want struct {
		rules  []model.ApprovalRule
		reason string
	}
	tests := []struct {
		name  string
		route route
		want  want
	}{
		{
			name: "a rule covers the protected branches by its flag, or by naming no branch; report and code owner rules are conditional",
			route: route{body: `[
			  {"id": 7, "name": "Sec", "rule_type": "regular", "approvals_required": 2, "applies_to_all_protected_branches": true, "protected_branches": [{"name": "main"}]},
			  {"name": "All Members", "rule_type": "any_approver", "approvals_required": 1, "protected_branches": []},
			  {"name": "Release", "approvals_required": 3, "protected_branches": [{"name": "release/*"}]},
			  {"name": "Coverage-Check", "rule_type": "report_approver", "approvals_required": 1},
			  {"name": "Docs", "rule_type": "code_owner", "approvals_required": 1}
			]`},
			want: want{rules: []model.ApprovalRule{
				{ID: 7, Name: "Sec", ApprovalsRequired: 2, CoversProtectedBranches: true},
				{Name: "All Members", ApprovalsRequired: 1, CoversProtectedBranches: true},
				{Name: "Release", ApprovalsRequired: 3},
				{Name: "Coverage-Check", ApprovalsRequired: 1, CoversProtectedBranches: true, Conditional: true},
				{Name: "Docs", ApprovalsRequired: 1, CoversProtectedBranches: true, Conditional: true},
			}},
		},
		{name: "none", route: route{body: `[]`}, want: want{rules: []model.ApprovalRule{}}},
		{name: "refused", route: refused, want: want{reason: "missing right"}},
		{name: "not found", route: route{status: http.StatusNotFound, body: `{"message": "404 Not Found"}`}, want: want{reason: "404 Not Found"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, _ := server(t, withRoutes(map[string]route{approvalRulesPath: tt.route}))
			rules, err := testReader(t, srv, &bytes.Buffer{}).approvalRules(t.Context())
			got := want{rules: rules}
			if err != nil {
				got.reason = reason(err)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestReaderApprovalSettings(t *testing.T) {
	t.Parallel()
	type want struct {
		settings *model.ApprovalSettings
		reason   string
	}
	tests := []struct {
		name  string
		route route
		want  want
	}{
		{
			name:  "every protection on: the author flag is the other way round",
			route: route{body: `{"merge_requests_author_approval": false, "merge_requests_disable_committers_approval": true, "disable_overriding_approvers_per_merge_request": true, "require_password_to_approve": true, "reset_approvals_on_push": true}`},
			want: want{settings: &model.ApprovalSettings{
				PreventApprovalByAuthor: true, PreventApprovalsByCommitters: true, PreventEditingApprovalRulesInMR: true, RequireReAuthToApprove: true,
				BehaviorWhenCommitIsAdded: "remove_all_approvals",
			}},
		},
		{
			name:  "every protection off",
			route: route{body: `{"merge_requests_author_approval": true}`},
			want:  want{settings: &model.ApprovalSettings{BehaviorWhenCommitIsAdded: "keep_approvals"}},
		},
		{name: "refused", route: refused, want: want{reason: "missing right"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, _ := server(t, withRoutes(map[string]route{approvalSettingsPath: tt.route}))
			settings, err := testReader(t, srv, &bytes.Buffer{}).approvalSettings(t.Context())
			got := want{settings: settings}
			if err != nil {
				got.reason = reason(err)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestBehaviorOnCommit(t *testing.T) {
	t.Parallel()
	type want struct {
		behavior string
	}
	tests := []struct {
		name     string
		settings gitlab.ProjectApprovals
		want     want
	}{
		{name: "kept", want: want{behavior: "keep_approvals"}},
		{name: "all removed", settings: gitlab.ProjectApprovals{ResetApprovalsOnPush: true}, want: want{behavior: "remove_all_approvals"}},
		{name: "code owners only", settings: gitlab.ProjectApprovals{SelectiveCodeOwnerRemovals: true}, want: want{behavior: "remove_approvals_by_code_owners"}},
		{name: "both flags: code owners only", settings: gitlab.ProjectApprovals{ResetApprovalsOnPush: true, SelectiveCodeOwnerRemovals: true}, want: want{behavior: "remove_approvals_by_code_owners"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{behavior: behaviorOnCommit(&tt.settings)})
		})
	}
}

func TestReaderMergeSettings(t *testing.T) {
	t.Parallel()
	type want struct {
		settings *model.MergeSettings
		err      error
	}
	tests := []struct {
		name    string
		project string
		want    want
	}{
		{
			name: "every setting of the project",
			project: `{"id": 1, "default_branch": "main", "merge_method": "ff", "squash_option": "always", "merge_pipelines_enabled": true, "merge_trains_enabled": true,
			  "allow_merge_on_skipped_pipeline": true, "resolve_outdated_diff_discussions": true, "printing_merge_request_link_enabled": true,
			  "remove_source_branch_after_merge": true, "only_allow_merge_if_pipeline_succeeds": true, "only_allow_merge_if_all_discussions_are_resolved": true}`,
			want: want{settings: &model.MergeSettings{
				MergeMethod: "ff", SquashOption: "always", MergePipelinesEnabled: true, MergeTrainsEnabled: true,
				AllowMergeOnSkippedPipeline: true, ResolveOutdatedDiffDiscussions: true, PrintingMergeRequestLinkEnabled: true,
				RemoveSourceBranchAfterMerge: true, PipelinesMustSucceed: true, AllThreadsMustBeResolved: true,
			}},
		},
		{
			name:    "a Free project leaves out the Premium settings: they are off",
			project: `{"id": 1, "default_branch": "main", "merge_method": "merge", "squash_option": "never"}`,
			want:    want{settings: &model.MergeSettings{MergeMethod: "merge", SquashOption: "never"}},
		},
		{name: "a token GitLab doesn't show them to", project: `{"id": 1, "default_branch": "main"}`, want: want{err: errHiddenSettings}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, _ := server(t, withRoutes(map[string]route{projectPath: {body: tt.project}}))
			settings, err := testReader(t, srv, &bytes.Buffer{}).mergeSettings()
			assert.Equal(t, tt.want, want{settings: settings, err: err})
		})
	}
}
