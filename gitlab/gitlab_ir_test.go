package gitlab

import (
	"reflect"
	"testing"

	"gopkg.in/yaml.v2"

	"github.com/getplumber/plumber/internal/ir"
	glab "gitlab.com/gitlab-org/api/client-go"
)

// TestBuildApprovalRules covers the approval-rules projection: an unreadable
// listing stays known=false (so ISSUE-502/504 report not-evaluable), and a
// known listing projects the stable ID (stringified), the renameable name,
// the approvals count, and protected-branch coverage.
func TestBuildApprovalRules(t *testing.T) {
	// nil protection -> not known, no rules.
	if got, known := buildApprovalRules(nil); got != nil || known {
		t.Fatalf("nil protection: got %v known %v, want nil/false", got, known)
	}

	// An unreadable listing (a 403 the collector recorded) stays known=false
	// even if rules are somehow present.
	if _, known := buildApprovalRules(&GitlabProtectionAnalysisData{MRApprovalRulesKnown: false}); known {
		t.Fatal("unreadable approval-rules listing must report known=false")
	}

	data := &GitlabProtectionAnalysisData{
		MRApprovalRulesKnown: true,
		MRApprovalRules: []*glab.ProjectApprovalRule{
			{ID: 42, Name: "Security", ApprovalsRequired: 1, AppliesToAllProtectedBranches: true},
			{ID: 7, Name: "Scoped", ApprovalsRequired: 2, ProtectedBranches: []*glab.ProtectedBranch{{Name: "main"}}},
			nil,
		},
	}
	got, known := buildApprovalRules(data)
	if !known {
		t.Fatal("known listing must report known=true")
	}
	if len(got) != 2 {
		t.Fatalf("want 2 projected rules (nil entry skipped), got %d", len(got))
	}
	if r := got[0]; r.ID != "42" || r.Name != "Security" || r.ApprovalsRequired != 1 || !r.AppliesToAllProtectedBranches || r.ProtectedBranchCount != 0 {
		t.Fatalf("rule 0 projection mismatch: %+v", r)
	}
	if r := got[1]; r.ID != "7" || r.ApprovalsRequired != 2 || r.AppliesToAllProtectedBranches || r.ProtectedBranchCount != 1 {
		t.Fatalf("rule 1 projection mismatch: %+v", r)
	}
}

func TestBuildSettingsVariables(t *testing.T) {
	// nil collector data -> not known, no variables, so a control keyed on
	// these reports not-evaluable rather than a false pass.
	if got, known := buildSettingsVariables(nil); got != nil || known {
		t.Fatalf("nil data: got %v known %v, want nil/false", got, known)
	}

	// An unreadable listing (a 401/403 the collector recorded) stays
	// known=false even if variables are somehow present.
	if _, known := buildSettingsVariables(&GitlabVariablesAnalysisData{Known: false}); known {
		t.Fatal("unreadable listing must report known=false")
	}

	// A known listing projects identity + flags. The value is fetched but
	// never projected: ir.SettingsVariable has no Value field, so the secret
	// cannot leak through the IR.
	data := &GitlabVariablesAnalysisData{
		Known: true,
		Variables: []CICDVariable{
			{Name: "AWS_KEY", Type: "env_var", Environment: "*", Protected: false, Masked: true, Value: "supersecretvalue"},
		},
	}
	got, known := buildSettingsVariables(data)
	if !known {
		t.Fatal("known listing must report known=true")
	}
	if len(got) != 1 {
		t.Fatalf("want 1 projected variable, got %d", len(got))
	}
	if v := got[0]; v.Name != "AWS_KEY" || v.Type != "env_var" || v.Environment != "*" || v.Protected || !v.Masked {
		t.Fatalf("projection mismatch: %+v", v)
	}
}

// TestBuildApprovalSettings covers the approval-settings projection: unread
// settings project to nil (so ISSUE-503 reports not-evaluable), booleans are
// normalized to positive-security form (author-approval polarity inverted),
// and the two GitLab reset flags collapse onto the behaviorWhenCommitIsAdded
// ladder the way the legacy platform derived it.
func TestBuildApprovalSettings(t *testing.T) {
	// nil protection, or settings the collector could not read -> nil.
	if got := buildApprovalSettings(nil); got != nil {
		t.Fatalf("nil protection: got %+v, want nil", got)
	}
	if got := buildApprovalSettings(&GitlabProtectionAnalysisData{}); got != nil {
		t.Fatalf("unread settings (403/404): got %+v, want nil", got)
	}

	// Polarity: author approval ALLOWED and committers/editing/re-auth all
	// off must project to all-false prevent* fields.
	weak := buildApprovalSettings(&GitlabProtectionAnalysisData{
		MRApprovalSettings: &glab.ProjectApprovals{
			MergeRequestsAuthorApproval: true,
		},
	})
	if weak == nil || weak.PreventApprovalByAuthor || weak.PreventApprovalsByCommitters ||
		weak.PreventEditingApprovalRulesInMR || weak.RequireReAuthToApprove {
		t.Fatalf("weak settings projection mismatch: %+v", weak)
	}
	if weak.BehaviorWhenCommitIsAdded != ir.MRApprovalBehaviorKeepApprovals {
		t.Fatalf("neither reset flag set must project keep_approvals, got %q", weak.BehaviorWhenCommitIsAdded)
	}

	// Polarity: everything locked down projects to all-true prevent* fields.
	strict := buildApprovalSettings(&GitlabProtectionAnalysisData{
		MRApprovalSettings: &glab.ProjectApprovals{
			MergeRequestsAuthorApproval:               false,
			MergeRequestsDisableCommittersApproval:    true,
			DisableOverridingApproversPerMergeRequest: true,
			RequirePasswordToApprove:                  true,
			ResetApprovalsOnPush:                      true,
		},
	})
	if strict == nil || !strict.PreventApprovalByAuthor || !strict.PreventApprovalsByCommitters ||
		!strict.PreventEditingApprovalRulesInMR || !strict.RequireReAuthToApprove {
		t.Fatalf("strict settings projection mismatch: %+v", strict)
	}
	if strict.BehaviorWhenCommitIsAdded != ir.MRApprovalBehaviorRemoveAllApprovals {
		t.Fatalf("reset_approvals_on_push alone must project remove_all_approvals, got %q", strict.BehaviorWhenCommitIsAdded)
	}

	// selective_code_owner_removals wins the ladder's middle rung whenever it
	// is set, even alongside reset_approvals_on_push (legacy derivation).
	for _, reset := range []bool{false, true} {
		selective := buildApprovalSettings(&GitlabProtectionAnalysisData{
			MRApprovalSettings: &glab.ProjectApprovals{
				ResetApprovalsOnPush:       reset,
				SelectiveCodeOwnerRemovals: true,
			},
		})
		if selective.BehaviorWhenCommitIsAdded != ir.MRApprovalBehaviorRemoveCodeOwnerApprovals {
			t.Fatalf("selective_code_owner_removals (reset=%v) must project remove_approvals_by_code_owners, got %q", reset, selective.BehaviorWhenCommitIsAdded)
		}
	}
}

// TestBuildSecurityPolicyProject pins the collector-data -> IR projection that
// decides abstain vs fire for ISSUE-601. The subtle case is a successful read
// with nothing linked (Known=true, no project): the projection must return a
// non-nil state with LinkedProjectID 0 so the rule's require-any mode fires,
// rather than nil (which would abstain and silently miss an unlinked project).
func TestBuildSecurityPolicyProject(t *testing.T) {
	cases := []struct {
		name string
		in   *SecurityPolicyData
		want *ir.SecurityPolicyProjectState
	}{
		{
			name: "nil data -> nil (control disabled, never collected)",
			in:   nil,
			want: nil,
		},
		{
			name: "unreadable (Known=false, no project) -> nil (abstain)",
			in:   &SecurityPolicyData{Known: false, Project: nil},
			want: nil,
		},
		{
			name: "read OK, none linked -> non-nil Known with id 0 (must fire)",
			in:   &SecurityPolicyData{Known: true, Project: nil},
			want: &ir.SecurityPolicyProjectState{Known: true, LinkedProjectID: 0, LinkedProjectPath: ""},
		},
		{
			name: "read OK, one linked -> non-nil Known with id/path",
			in:   &SecurityPolicyData{Known: true, Project: &SecurityPolicyProjectLink{ID: 42, FullPath: "grp/pol"}},
			want: &ir.SecurityPolicyProjectState{Known: true, LinkedProjectID: 42, LinkedProjectPath: "grp/pol"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := buildSecurityPolicyProject(tc.in)
			if tc.want == nil {
				if got != nil {
					t.Fatalf("expected nil projection, got %+v", got)
				}
				return
			}
			if got == nil {
				t.Fatalf("expected non-nil projection %+v, got nil", tc.want)
			}
			if got.Known != tc.want.Known || got.LinkedProjectID != tc.want.LinkedProjectID || got.LinkedProjectPath != tc.want.LinkedProjectPath {
				t.Fatalf("projection mismatch: got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestToNormalizedPipeline_Empty(t *testing.T) {
	pipeline := ToNormalizedPipeline("group/project", "main", "", nil, nil, nil, nil, nil, nil)
	if pipeline.Provider != ir.ProviderGitLab {
		t.Fatalf("expected provider gitlab, got %q", pipeline.Provider)
	}
	if pipeline.ProjectPath != "group/project" {
		t.Fatalf("expected project path propagated, got %q", pipeline.ProjectPath)
	}
	if pipeline.DefaultBranch != "main" {
		t.Fatalf("expected default branch propagated, got %q", pipeline.DefaultBranch)
	}
	if len(pipeline.Jobs) != 0 {
		t.Fatalf("expected no jobs, got %d", len(pipeline.Jobs))
	}
}

func TestToNormalizedPipeline_JobsAndImages(t *testing.T) {
	origin := &GitlabPipelineOriginData{
		JobMap: map[string]*GitlabPipelineJobData{
			"build":  {Name: "build"},
			"deploy": {Name: "deploy"},
			"lint":   {Name: "lint"},
		},
	}
	images := &GitlabPipelineImageData{
		Images: []GitlabPipelineImageInfo{
			{Job: "build", Link: "docker.io/alpine:3.20", Name: "alpine", Tag: "3.20"},
			{Job: "deploy", Link: "registry.example.com/deployer@sha256:abcdef", Name: "deployer"},
		},
	}

	pipeline := ToNormalizedPipeline("grp/proj", "main", "", origin, images, nil, nil, nil, nil)

	if got := len(pipeline.Jobs); got != 3 {
		t.Fatalf("expected 3 jobs, got %d", got)
	}

	// Sorted alphabetically: build, deploy, lint
	names := []string{pipeline.Jobs[0].Name, pipeline.Jobs[1].Name, pipeline.Jobs[2].Name}
	expected := []string{"build", "deploy", "lint"}
	for i := range names {
		if names[i] != expected[i] {
			t.Fatalf("jobs[%d]: expected %q, got %q", i, expected[i], names[i])
		}
	}

	if pipeline.Jobs[0].Image == nil || pipeline.Jobs[0].Image.Tag != "3.20" {
		t.Fatalf("build job image: expected tag 3.20, got %+v", pipeline.Jobs[0].Image)
	}
	if pipeline.Jobs[1].Image == nil || pipeline.Jobs[1].Image.Digest != "sha256:abcdef" {
		t.Fatalf("deploy job image: expected digest sha256:abcdef, got %+v", pipeline.Jobs[1].Image)
	}
	if pipeline.Jobs[2].Image != nil {
		t.Fatalf("lint job: expected no image, got %+v", pipeline.Jobs[2].Image)
	}
}

func TestToNormalizedPipeline_NilJobInMap(t *testing.T) {
	origin := &GitlabPipelineOriginData{
		JobMap: map[string]*GitlabPipelineJobData{
			"valid":     {Name: "valid"},
			"corrupted": nil,
		},
	}

	pipeline := ToNormalizedPipeline("grp/proj", "main", "", origin, nil, nil, nil, nil, nil)
	if got := len(pipeline.Jobs); got != 1 {
		t.Fatalf("expected 1 job (nil entry skipped), got %d", got)
	}
	if pipeline.Jobs[0].Name != "valid" {
		t.Fatalf("expected valid job kept, got %q", pipeline.Jobs[0].Name)
	}
}

// TestBuildMRSettings covers the MR-settings projection. buildMRSettings copies
// ten fields straight across from GitLab's project payload, and nothing else
// exercises it: every ISSUE-506 test hand-builds an ir.MRSettings and bypasses
// the projection, so a swapped or mis-pointed field mapping would produce wrong
// compliance results with the whole suite green. Each field is given a value
// distinct from its neighbours so a transposition cannot pass by coincidence.
func TestBuildMRSettings(t *testing.T) {
	// Unread settings project to nil, so ISSUE-506 abstains and reports
	// not-evaluable rather than a false pass.
	if got := buildMRSettings(nil); got != nil {
		t.Fatalf("nil protection: got %+v, want nil", got)
	}
	if got := buildMRSettings(&GitlabProtectionAnalysisData{}); got != nil {
		t.Fatalf("unread project payload: got %+v, want nil", got)
	}

	// The four booleans are deliberately NOT all true: an alternating pattern
	// catches a mapping that points at the wrong source field.
	got := buildMRSettings(&GitlabProtectionAnalysisData{
		MRSettings: &glab.Project{
			MergeMethod:                               glab.FastForwardMerge,
			SquashOption:                              glab.SquashOptionDefaultOn,
			MergePipelinesEnabled:                     true,
			MergeTrainsEnabled:                        false,
			AllowMergeOnSkippedPipeline:               true,
			ResolveOutdatedDiffDiscussions:            false,
			PrintingMergeRequestLinkEnabled:           true,
			RemoveSourceBranchAfterMerge:              false,
			OnlyAllowMergeIfPipelineSucceeds:          true,
			OnlyAllowMergeIfAllDiscussionsAreResolved: false,
		},
	})
	if got == nil {
		t.Fatal("populated project payload projected to nil")
	}
	if got.MergeMethod != string(glab.FastForwardMerge) {
		t.Errorf("MergeMethod = %q, want %q", got.MergeMethod, glab.FastForwardMerge)
	}
	if got.SquashOption != string(glab.SquashOptionDefaultOn) {
		t.Errorf("SquashOption = %q, want %q", got.SquashOption, glab.SquashOptionDefaultOn)
	}
	if !got.MergePipelinesEnabled {
		t.Error("MergePipelinesEnabled = false, want true")
	}
	if got.MergeTrainsEnabled {
		t.Error("MergeTrainsEnabled = true, want false (mapped from the wrong field?)")
	}
	if !got.AllowMergeOnSkippedPipeline {
		t.Error("AllowMergeOnSkippedPipeline = false, want true")
	}
	if got.ResolveOutdatedDiffDiscussions {
		t.Error("ResolveOutdatedDiffDiscussions = true, want false (mapped from the wrong field?)")
	}
	if !got.PrintingMergeRequestLinkEnabled {
		t.Error("PrintingMergeRequestLinkEnabled = false, want true")
	}
	if got.RemoveSourceBranchAfterMerge {
		t.Error("RemoveSourceBranchAfterMerge = true, want false (mapped from the wrong field?)")
	}
	if !got.PipelinesMustSucceed {
		t.Error("pipelinesMustSucceed true must survive the projection")
	}
	if got.AllThreadsMustBeResolved {
		t.Error("allThreadsMustBeResolved false must survive the projection")
	}
}

// TestBuildIncludesCarriesTemplateIdentityWithoutALatestVersion covers a
// versioned project include whose source project's tag listing could not be
// read (private repository, insufficient rights): the collector still sets
// FromPlumber and PlumberOrigin.Path from the ref alone, and buildIncludes
// must carry that identity into Path or AltPath so template-matching rules
// (pipelineMustIncludeTemplate) still recognise the include - even though no
// Current (latest) version is known.
func TestBuildIncludesCarriesTemplateIdentityWithoutALatestVersion(t *testing.T) {
	origin := &GitlabPipelineOriginData{
		Origins: []GitlabPipelineOriginDataFull{
			{
				GitlabPipelineOriginDataGeneric: GitlabPipelineOriginDataGeneric{
					OriginType:  originProject,
					FromPlumber: true,
					PlumberOrigin: GitlabPipelineJobPlumberOrigin{
						Path:          "templates/trivy/trivy",
						LatestVersion: "", // the tag listing failed
					},
					GitlabIncludeOrigin: IncludeOriginWithoutRef{
						Location: "templates/trivy/trivy.yml",
						Type:     glOriginProject,
						Project:  "my-org/templates",
					},
				},
				GitlabPipelineOriginDataProjectSpecific: GitlabPipelineOriginDataProjectSpecific{
					Version: "0.1.0",
				},
			},
		},
	}

	got := buildIncludes(origin, ".gitlab-ci.yml")
	if len(got) != 1 {
		t.Fatalf("expected exactly one include, got %d", len(got))
	}
	inc := got[0]

	if inc.Current != "" {
		t.Errorf("Current = %q, want empty (the latest version could not be determined)", inc.Current)
	}
	if inc.Path != "templates/trivy/trivy" && inc.AltPath != "templates/trivy/trivy" {
		t.Errorf("expected the template identity (templates/trivy/trivy) in Path or AltPath, got Path=%q AltPath=%q", inc.Path, inc.AltPath)
	}
}

// TestBuildIncludesExposesTemplateIdentityWhenFilePathDiffersFromTheTagName
// covers the repository layout that TestBuildIncludesCarriesTemplateIdentityWithoutALatestVersion
// does not: a template whose file path in its source project has nothing to
// do with the name its tags are pinned under. Here the include is
// `project: bigtech-150/templates/hub, ref: gitleaks@1.2.2, file: /jobs/gitleaks/gitleaks.yml`,
// which GitLab serves back with the location `jobs/gitleaks/gitleaks.yml`.
// Neither Path (`jobs/gitleaks/gitleaks.yml`) nor its extension-less AltPath
// (`jobs/gitleaks/gitleaks`) equals the template's own identity (`gitleaks`),
// so a policy requiring the template `gitleaks` has nothing to match against
// unless the identity is exposed on its own field.
func TestBuildIncludesExposesTemplateIdentityWhenFilePathDiffersFromTheTagName(t *testing.T) {
	origin := &GitlabPipelineOriginData{
		Origins: []GitlabPipelineOriginDataFull{
			{
				GitlabPipelineOriginDataGeneric: GitlabPipelineOriginDataGeneric{
					OriginType:  originProject,
					FromPlumber: true,
					PlumberOrigin: GitlabPipelineJobPlumberOrigin{
						Path: "gitleaks",
					},
					GitlabIncludeOrigin: IncludeOriginWithoutRef{
						Location: "jobs/gitleaks/gitleaks.yml",
						Type:     glOriginProject,
						Project:  "bigtech-150/templates/hub",
					},
				},
				GitlabPipelineOriginDataProjectSpecific: GitlabPipelineOriginDataProjectSpecific{
					Version: "1.2.2",
				},
			},
		},
	}

	got := buildIncludes(origin, ".gitlab-ci.yml")
	if len(got) != 1 {
		t.Fatalf("expected exactly one include, got %d", len(got))
	}
	inc := got[0]

	// The file-location forms are unaffected by this fix: they still read
	// the include's actual path in its source project.
	if inc.Path != "jobs/gitleaks/gitleaks.yml" {
		t.Errorf("Path = %q, want %q (unaffected by the identity fix)", inc.Path, "jobs/gitleaks/gitleaks.yml")
	}
	if inc.AltPath != "jobs/gitleaks/gitleaks" {
		t.Errorf("AltPath = %q, want %q (unaffected by the identity fix)", inc.AltPath, "jobs/gitleaks/gitleaks")
	}
	if inc.TemplatePath != "gitleaks" {
		t.Errorf("TemplatePath = %q, want %q (the template's own identity, from the ref)", inc.TemplatePath, "gitleaks")
	}
}

// TestBuildJobs_RunnerTags covers the dependencies-graph requirement that the
// pipeline model carries each job's runner tags (design spec
// 2026-09-23-dependencies-graph-design section 5: the push's `bom` names a
// job's runner_tags, and the CLI is the only parser of CI configuration).
//
// The list is de-duplicated and sorted so the wire order never depends on
// authoring order, and a job with no `tags:` keeps a nil slice rather than
// an empty one, which is what keeps the key out of the JSON. The `default:`
// inheritance is TestBuildJobs_DefaultTagsAndKeywords's.
func TestBuildJobs_RunnerTags(t *testing.T) {
	const merged = `
build:
  image: node:20
  tags: [docker, linux, docker]
lint:
  image: node:20
`
	var conf GitlabCIConf
	if err := yaml.Unmarshal([]byte(merged), &conf); err != nil {
		t.Fatalf("merged fixture does not parse: %v", err)
	}
	origin := &GitlabPipelineOriginData{
		JobMap: map[string]*GitlabPipelineJobData{
			"build": {Name: "build"},
			"lint":  {Name: "lint"},
		},
		MergedConf: &conf,
	}

	byName := map[string]ir.Job{}
	for _, j := range buildJobs(origin, nil, ".gitlab-ci.yml", nil) {
		byName[j.Name] = j
	}

	if got, want := byName["build"].Tags, []string{"docker", "linux"}; !reflect.DeepEqual(got, want) {
		t.Errorf("build.Tags = %#v, want %#v (de-duplicated and sorted)", got, want)
	}
	if got := byName["lint"].Tags; got != nil {
		t.Errorf("lint.Tags = %#v, want nil: a job with no tags: keyword claims no runner tag", got)
	}
}

// TestBuildJobs_DefaultTagsAndKeywords pins what a job inherits from
// `default:`, which GitLab's merged configuration leaves where it was
// written: the tags, unless the job sets its own (an empty list included) or
// its `inherit:` turns them off, and the keyword names the gitlab_keywords
// capability recognizer reads (its own keys plus the inherited ones).
func TestBuildJobs_DefaultTagsAndKeywords(t *testing.T) {
	const merged = `
default:
  tags: [corp, linux]
  id_tokens:
    VAULT_ID_TOKEN:
      aud: https://vault.example.com
  retry: 1
plain:
  script: [make]
own-tags:
  script: [make]
  tags: [gpu]
no-tags:
  script: [make]
  tags: []
inherit-none:
  script: [make]
  inherit:
    default: false
inherit-list:
  script: [make]
  inherit:
    default: [id_tokens]
secrets:
  script: [make]
  secrets:
    DATABASE_PASSWORD:
      vault: production/db/password@ops
`
	type want struct {
		tags     []string
		keywords []string
	}
	tests := map[string]want{
		"plain":        {[]string{"corp", "linux"}, []string{"id_tokens", "retry", "script", "tags"}},
		"own-tags":     {[]string{"gpu"}, []string{"id_tokens", "retry", "script", "tags"}},
		"no-tags":      {nil, []string{"id_tokens", "retry", "script", "tags"}},
		"inherit-none": {nil, []string{"inherit", "script"}},
		"inherit-list": {nil, []string{"id_tokens", "inherit", "script"}},
		"secrets":      {[]string{"corp", "linux"}, []string{"id_tokens", "retry", "script", "secrets", "tags"}},
	}
	conf, err := ParseGitlabCIConf([]byte(merged))
	if err != nil {
		t.Fatalf("merged fixture does not parse: %v", err)
	}
	jobMap := map[string]*GitlabPipelineJobData{}
	for name := range tests {
		jobMap[name] = &GitlabPipelineJobData{Name: name}
	}
	origin := &GitlabPipelineOriginData{JobMap: jobMap, MergedConf: conf}
	byName := map[string]ir.Job{}
	for _, j := range buildJobs(origin, nil, ".gitlab-ci.yml", nil) {
		byName[j.Name] = j
	}
	for name, w := range tests {
		t.Run(name, func(t *testing.T) {
			j := byName[name]
			if got := (want{j.Tags, j.Keywords}); !reflect.DeepEqual(got, w) {
				t.Errorf("got %+v, want %+v", got, w)
			}
		})
	}
}

// TestBuildJobs_ReportTypesFromArtifactsReports covers the keys of the job's
// artifacts.reports map (secret_detection, sast, ...), which the platform's
// pipeline capabilities read as evidence a job runs a scanner.
func TestBuildJobs_ReportTypesFromArtifactsReports(t *testing.T) {
	const merged = `
secret_scan:
  script:
    - gitleaks detect
  artifacts:
    paths:
      - gl-secret-detection-report.json
    reports:
      secret_detection: gl-secret-detection-report.json
      sast: gl-sast-report.json
build:
  script:
    - make
`
	var conf GitlabCIConf
	if err := yaml.Unmarshal([]byte(merged), &conf); err != nil {
		t.Fatalf("merged fixture does not parse: %v", err)
	}
	origin := &GitlabPipelineOriginData{
		JobMap: map[string]*GitlabPipelineJobData{
			"secret_scan": {Name: "secret_scan"},
			"build":       {Name: "build"},
		},
		MergedConf: &conf,
	}

	byName := map[string]ir.Job{}
	for _, j := range buildJobs(origin, nil, ".gitlab-ci.yml", nil) {
		byName[j.Name] = j
	}

	if got, want := byName["secret_scan"].ReportTypes, []string{"sast", "secret_detection"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("secret_scan ReportTypes = %v, want %v (sorted keys of artifacts.reports)", got, want)
	}
	if got := byName["build"].ReportTypes; len(got) != 0 {
		t.Fatalf("build ReportTypes = %v, want none", got)
	}
}

// TestExtractGitLabTags covers the polymorphic `tags:` keyword: GitLab accepts
// a list of strings, and authors reach the parser with a bare string or a list
// holding a non-string entry. Nothing is invented and nothing panics: entries
// are trimmed, empties dropped, non-strings skipped.
func TestExtractGitLabTags(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   any
		want []string
	}{
		{"nil", nil, nil},
		{"bare string", "docker", []string{"docker"}},
		{"blank string", "   ", nil},
		{"list", []any{" linux ", "docker", "docker"}, []string{"docker", "linux"}},
		{"list with a non-string", []any{"docker", 42, nil, ""}, []string{"docker"}},
		{"not a tags value", map[any]any{"a": "b"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := extractGitLabTags(tc.in); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("extractGitLabTags(%#v) = %#v, want %#v", tc.in, got, tc.want)
			}
		})
	}
}

func TestClassifyFunctionRef(t *testing.T) {
	cases := []struct {
		name           string
		ref            string
		expectedKind   string
		expectedDeprec bool
	}{
		{"oci_registry_tag", "registry.gitlab.com/gitlab-org/ci-cd/runner-tools/example/echo:1", "oci", false},
		{"oci_digest", "registry.gitlab.com/gitlab-org/example/echo@sha256:abcd1234", "oci", false},
		{"oci_no_slash", "echo:1", "oci", false},
		{"local_relative", "./path/to/my-function", "local", false},
		{"local_relative_parent", "../shared/my-function", "local", false},
		{"local_absolute", "/opt/gitlab-functions/my-function", "local", false},
		{"git_deprecated", "gitlab.com/funcs/my-git-repo@v1.0.0", "git", true},
		{"builtin", "builtin://function/oci/build", "builtin", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kind, deprecated := classifyFunctionRef(tc.ref)
			if kind != tc.expectedKind || deprecated != tc.expectedDeprec {
				t.Fatalf("classifyFunctionRef(%q) = (%q, %v), want (%q, %v)", tc.ref, kind, deprecated, tc.expectedKind, tc.expectedDeprec)
			}
		})
	}
}

func TestExtractGitLabRunSteps(t *testing.T) {
	steps := []any{
		map[any]any{
			"name": "say_hi",
			"func": "registry.gitlab.com/gitlab-org/ci-cd/runner-tools/example/echo:1",
		},
		map[any]any{
			"name": "legacy",
			"step": "registry.gitlab.com/gitlab-org/example/legacy:1",
		},
	}
	fns := extractGitLabRunSteps(steps)
	if len(fns) != 2 {
		t.Fatalf("expected 2 functions, got %d (%+v)", len(fns), fns)
	}
	if fns[0].Name != "say_hi" || fns[0].Kind != "oci" || fns[0].Deprecated {
		t.Fatalf("unexpected func: entry: %+v", fns[0])
	}
	if fns[1].Name != "legacy" || fns[1].Ref != "registry.gitlab.com/gitlab-org/example/legacy:1" || !fns[1].Deprecated {
		t.Fatalf("unexpected step: entry: %+v", fns[1])
	}
}

// The structured `func: {git|oci: {...}}` forms are live references the runner
// loads; it must reach the policy like the short form, never be dropped.
func TestExtractGitLabRunStepsStructuredForm(t *testing.T) {
	cases := []struct {
		name       string
		step       map[any]any
		wantRef    string
		wantKind   string
		wantDeprec bool
	}{
		{
			name:       "git_url_rev",
			step:       map[any]any{"func": map[any]any{"git": map[any]any{"url": "gitlab.com/funcs/my-git-repo", "rev": "main"}}},
			wantRef:    "gitlab.com/funcs/my-git-repo@main",
			wantKind:   "git",
			wantDeprec: true,
		},
		{
			name:       "git_dir_and_file",
			step:       map[any]any{"func": map[any]any{"git": map[any]any{"url": "gitlab.com/funcs/repo", "rev": "v1.0.0", "dir": "/my-functions/sub/", "file": "my-func.yml"}}},
			wantRef:    "gitlab.com/funcs/repo/-/my-functions/sub/my-func.yml@v1.0.0",
			wantKind:   "git",
			wantDeprec: true,
		},
		{
			name:       "git_file_only",
			step:       map[any]any{"func": map[any]any{"git": map[any]any{"url": "gitlab.com/funcs/repo", "rev": "main", "file": "other.yml"}}},
			wantRef:    "gitlab.com/funcs/repo/-/other.yml@main",
			wantKind:   "git",
			wantDeprec: true,
		},
		{
			// Scheme and credentials are dropped so the host the policy
			// compares is the real one, not the userinfo.
			name:       "git_url_scheme_and_credentials",
			step:       map[any]any{"func": map[any]any{"git": map[any]any{"url": "https://gitlab-ci-token:secret@gitlab.com/my-group/repo.git", "rev": "main"}}},
			wantRef:    "gitlab.com/my-group/repo@main",
			wantKind:   "git",
			wantDeprec: true,
		},
		{
			// A numeric rev (`rev: 1`) is decoded as an int by yaml.v2.
			name:       "git_numeric_rev",
			step:       map[any]any{"func": map[any]any{"git": map[any]any{"url": "gitlab.com/funcs/repo", "rev": 1}}},
			wantRef:    "gitlab.com/funcs/repo@1",
			wantKind:   "git",
			wantDeprec: true,
		},
		{
			name:       "step_alias_map",
			step:       map[any]any{"step": map[any]any{"git": map[any]any{"url": "gitlab.com/funcs/repo", "rev": "main"}}},
			wantRef:    "gitlab.com/funcs/repo@main",
			wantKind:   "git",
			wantDeprec: true,
		},
		{
			name:     "git_missing_rev_fails_closed",
			step:     map[any]any{"func": map[any]any{"git": map[any]any{"url": "gitlab.com/funcs/repo"}}},
			wantRef:  `{"git":{"url":"gitlab.com/funcs/repo"}}`,
			wantKind: "unknown",
		},
		{
			// The structured OCI form (stepOciReference in the GitLab CI
			// schema): registry, repository and tag are all required.
			name:     "oci_registry_repository_tag",
			step:     map[any]any{"func": map[any]any{"oci": map[any]any{"registry": "registry.gitlab.com", "repository": "/my-group/my-project/echo/", "tag": "1.0.0", "dir": "steps", "file": "func.yml"}}},
			wantRef:  "registry.gitlab.com/my-group/my-project/echo:1.0.0",
			wantKind: "oci",
		},
		{
			// A numeric tag (`tag: 1`) is decoded as an int by yaml.v2.
			name:     "oci_numeric_tag_with_port",
			step:     map[any]any{"func": map[any]any{"oci": map[any]any{"registry": "registry.example.com:5000", "repository": "x/echo", "tag": 1}}},
			wantRef:  "registry.example.com:5000/x/echo:1",
			wantKind: "oci",
		},
		{
			name:     "oci_missing_registry_fails_closed",
			step:     map[any]any{"func": map[any]any{"oci": map[any]any{"repository": "registry.example.com/x", "tag": "1"}}},
			wantRef:  `{"oci":{"repository":"registry.example.com/x","tag":"1"}}`,
			wantKind: "unknown",
		},
		{
			name:     "list_value_fails_closed",
			step:     map[any]any{"func": []any{"a", "b"}},
			wantRef:  `["a","b"]`,
			wantKind: "unknown",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.step["name"] = "say_hi"
			fns := extractGitLabRunSteps([]any{tc.step})
			if len(fns) != 1 {
				t.Fatalf("expected 1 function, got %d (%+v)", len(fns), fns)
			}
			got := fns[0]
			if got.Name != "say_hi" || got.Ref != tc.wantRef || got.Kind != tc.wantKind || got.Deprecated != tc.wantDeprec {
				t.Fatalf("got %+v, want ref=%q kind=%q deprecated=%v", got, tc.wantRef, tc.wantKind, tc.wantDeprec)
			}
		})
	}
}

func TestExtractGitLabRunStepsSkipsStepsWithoutFunction(t *testing.T) {
	steps := []any{
		map[any]any{"name": "inline", "script": "echo hi"},
		map[any]any{"name": "null_func", "func": nil},
		map[any]any{"name": "empty_func", "func": ""},
	}
	if fns := extractGitLabRunSteps(steps); len(fns) != 0 {
		t.Fatalf("expected no functions, got %+v", fns)
	}
}

// TestBuildJobs_OriginIncludeNamesTheDefiningInclude covers ir.Job.OriginInclude, the
// identity (Source, or Path when Source is empty) of the include that defined a job, which
// the pipeline capabilities' include rule matches (spec 2026-10-16 pipeline capabilities,
// evidence `include`). A job the project's own CI file defines keeps it empty, and a job
// listed by several origins keeps the first.
func TestBuildJobs_OriginIncludeNamesTheDefiningInclude(t *testing.T) {
	tmpl := GitlabPipelineOriginDataFull{}
	tmpl.OriginType = "template"
	tmpl.GitlabIncludeOrigin.Location = "Security/Secret-Detection.gitlab-ci.yml"
	tmpl.Jobs = []GitlabPipelineJobData{{Name: "secret_detection"}, {Name: "shared"}}
	comp := GitlabPipelineOriginDataFull{}
	comp.OriginType = "component"
	comp.GitlabComponent.ComponentIncludePath = "gitlab.com/acme/ci/secret-detection@1.0.0"
	comp.Jobs = []GitlabPipelineJobData{{Name: "comp_scan"}, {Name: "shared"}}
	plumberTmpl := GitlabPipelineOriginDataFull{}
	plumberTmpl.OriginType = "project"
	plumberTmpl.FromPlumber = true
	plumberTmpl.PlumberOrigin.Path = "gitleaks"
	plumberTmpl.Jobs = []GitlabPipelineJobData{{Name: "plumber_scan"}}
	// A local include: its job is both listed by an origin with a real identity and marked
	// hardcoded (the project's own files define it), so the hardcoded guard alone keeps its
	// OriginInclude empty; without the guard it would name the local file.
	local := GitlabPipelineOriginDataFull{}
	local.OriginType = "local"
	local.GitlabIncludeOrigin.Location = ".ci/scan.gitlab-ci.yml"
	local.Jobs = []GitlabPipelineJobData{{Name: "local_scan"}}
	origin := &GitlabPipelineOriginData{
		JobMap: map[string]*GitlabPipelineJobData{
			"secret_detection": {Name: "secret_detection"},
			"comp_scan":        {Name: "comp_scan"},
			"shared":           {Name: "shared"},
			"plumber_scan":     {Name: "plumber_scan"},
			"build":            {Name: "build"},
			"local_scan":       {Name: "local_scan"},
		},
		JobHardcodedMap: map[string]bool{"build": true, "local_scan": true},
		Origins:         []GitlabPipelineOriginDataFull{tmpl, comp, plumberTmpl, local},
	}

	byName := map[string]ir.Job{}
	for _, j := range buildJobs(origin, nil, ".gitlab-ci.yml", nil) {
		byName[j.Name] = j
	}
	want := map[string]string{
		"secret_detection": "Security/Secret-Detection.gitlab-ci.yml",
		"comp_scan":        "gitlab.com/acme/ci/secret-detection@1.0.0",
		"shared":           "Security/Secret-Detection.gitlab-ci.yml",
		"plumber_scan":     "gitleaks",
		"build":            "",
		"local_scan":       "",
	}
	for name, w := range want {
		if got := byName[name].OriginInclude; got != w {
			t.Errorf("%s.OriginInclude = %q, want %q", name, got, w)
		}
	}
}

// TestBuildIncludesCarriesTheProjectOfAProjectInclude encodes spec 4.3, the
// gitlab_include_project subject: a project include carries the project path
// as written in its `include: project:` entry, apart from the file (Source)
// and the ref; any other include kind leaves it empty.
func TestBuildIncludesCarriesTheProjectOfAProjectInclude(t *testing.T) {
	origin := &GitlabPipelineOriginData{
		Origins: []GitlabPipelineOriginDataFull{
			{
				GitlabPipelineOriginDataGeneric: GitlabPipelineOriginDataGeneric{
					OriginType: originProject,
					GitlabIncludeOrigin: IncludeOriginWithoutRef{
						Location: "templates/secrets.yml",
						Type:     glOriginProject,
						Project:  "security/ci-templates",
					},
				},
				GitlabPipelineOriginDataProjectSpecific: GitlabPipelineOriginDataProjectSpecific{
					Version: "v2",
				},
			},
			{
				GitlabPipelineOriginDataGeneric: GitlabPipelineOriginDataGeneric{
					OriginType: originTemplate,
					GitlabIncludeOrigin: IncludeOriginWithoutRef{
						Location: "Jobs/Secret-Detection.gitlab-ci.yml",
						Type:     glOriginTemplate,
					},
				},
			},
		},
	}

	got := buildIncludes(origin, ".gitlab-ci.yml")
	if len(got) != 2 {
		t.Fatalf("expected two includes, got %d", len(got))
	}
	if got[0].Project != "security/ci-templates" || got[0].Source != "templates/secrets.yml" || got[0].Ref != "v2" {
		t.Errorf("project include = Project %q Source %q Ref %q, want the project, the file and the ref apart", got[0].Project, got[0].Source, got[0].Ref)
	}
	if got[1].Project != "" {
		t.Errorf("template include Project = %q, want empty", got[1].Project)
	}
}

func TestToNormalizedPipelineProjectsMemberCounts(t *testing.T) {
	known := &GitlabMembersAnalysisData{Known: true, Counts: MemberCounts{Owners: 2, Maintainers: 3, Developers: 4, Total: 11}}
	pipeline := ToNormalizedPipeline("grp/proj", "main", "", nil, nil, nil, nil, nil, known)
	if !pipeline.ProjectMembersKnown || pipeline.ProjectMembers == nil {
		t.Fatalf("a known collection must project: %+v", pipeline.ProjectMembers)
	}
	if pipeline.ProjectMembers.Owners != 2 || pipeline.ProjectMembers.Total != 11 {
		t.Fatalf("counts = %+v", pipeline.ProjectMembers)
	}

	unknown := &GitlabMembersAnalysisData{Known: false}
	pipeline = ToNormalizedPipeline("grp/proj", "main", "", nil, nil, nil, nil, nil, unknown)
	if pipeline.ProjectMembersKnown || pipeline.ProjectMembers != nil {
		t.Fatalf("an unknown collection must project nothing: known=%v counts=%+v", pipeline.ProjectMembersKnown, pipeline.ProjectMembers)
	}

	pipeline = ToNormalizedPipeline("grp/proj", "main", "", nil, nil, nil, nil, nil, nil)
	if pipeline.ProjectMembersKnown || pipeline.ProjectMembers != nil {
		t.Fatal("no collection must project nothing")
	}
}
