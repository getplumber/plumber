package control

import (
	"net/http/httptest"
	"testing"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/gitlab"
	"github.com/sirupsen/logrus"
)

// brokenQuotaPolicy trips eval_conflict_error and declares ISSUE-507, so its
// failure must land on the member quota control.
const brokenQuotaPolicy = `package brokenquota
import rego.v1
pick(x) := 1 if { x == x }
pick(x) := 2 if { x == x }
deny contains {"code": "ISSUE-507", "severity": "high", "message": "never"} if { pick(1) == 1 }
`

func ciLessServer(t *testing.T, mutate func(*gitlabRecorder)) *httptest.Server {
	t.Helper()
	rec := &gitlabRecorder{sha: "0123456789abcdef0123456789abcdef01234567", membersBody: fiveOwners()}
	mutate(rec)
	srv := httptest.NewServer(rec)
	t.Cleanup(srv.Close)
	return srv
}

// A failing member quota module on a project without a CI file must not read
// as a pass: the control is policy_evaluation_failed, and a failing module of
// ANOTHER control changes nothing on this path.
func TestMemberQuotaLimitedPathAppliesItsOwnPolicyFailure(t *testing.T) {
	prev := policyFS
	policyFS = policiesPlus(t, map[string]string{"brokenquota.rego": brokenQuotaPolicy, "brokengl.rego": brokenPolicyGitLab})
	t.Cleanup(func() { policyFS = prev })

	srv := ciLessServer(t, func(r *gitlabRecorder) { r.noCIFile = true })
	conf := memberQuotaOnlyConf(t, srv.URL, "      ownerMax: 3\n")
	result, err := RunAnalysis(conf)
	if err != nil {
		t.Fatalf("analysis failed: %v", err)
	}
	if got := result.NotEvaluable[controlProjectMemberQuota]; got != ReasonPolicyEvaluationFailed {
		t.Fatalf("NotEvaluable[%s] = %q, want %q", controlProjectMemberQuota, got, ReasonPolicyEvaluationFailed)
	}
	entry := findControlEntry(t, GitLabControls(conf.PlumberConfig), controlProjectMemberQuota)
	if got := StatusFor(entry, result, 0); got != StatusError {
		t.Errorf("StatusFor = %q, want %q", got, StatusError)
	}
	if _, marked := result.NotEvaluable["branchMustBeProtected"]; marked {
		t.Errorf("another control's failing module must not mark it on the limited path: %v", result.NotEvaluable)
	}
}

// Enabled with no bound on a project without a CI file: config_required, not
// a bare error and not a pass.
func TestMemberQuotaLimitedPathNoBoundIsConfigRequired(t *testing.T) {
	srv := ciLessServer(t, func(r *gitlabRecorder) { r.noCIFile = true })
	result, err := RunAnalysis(memberQuotaOnlyConf(t, srv.URL, ""))
	if err != nil {
		t.Fatalf("analysis failed: %v", err)
	}
	if got := result.NotEvaluable[controlProjectMemberQuota]; got != ReasonConfigRequired {
		t.Errorf("NotEvaluable[%s] = %q, want %q", controlProjectMemberQuota, got, ReasonConfigRequired)
	}
}

// The platform-mode shape of the same case: the snapshot lane is served, so
// the counts are KNOWN whether or not a bound is set. With no bound the
// helper must still say config_required rather than leave a passed.
func TestAttachMemberQuotaOnlyServedLaneNoBoundIsConfigRequired(t *testing.T) {
	conf := memberQuotaOnlyConf(t, "http://unused.invalid", "")
	result := &AnalysisResult{}
	known := &gitlab.GitlabMembersAnalysisData{Known: true, Counts: gitlab.MemberCounts{Owners: 5, Total: 5}}
	attachMemberQuotaOnly(logrus.NewEntry(logrus.New()), conf, &gitlab.Project{DefaultBranch: "main"}, known, result)

	if got := result.NotEvaluable[controlProjectMemberQuota]; got != ReasonConfigRequired {
		t.Errorf("NotEvaluable[%s] = %q, want %q", controlProjectMemberQuota, got, ReasonConfigRequired)
	}
	entry := findControlEntry(t, GitLabControls(conf.PlumberConfig), controlProjectMemberQuota)
	if got := StatusFor(entry, result, 0); got != StatusError {
		t.Errorf("StatusFor = %q, want %q", got, StatusError)
	}
}

// The image-network return calls the same helper with known counts: the
// finding must be attached there too.
func TestAttachMemberQuotaOnlyAttachesTheFindingAndOnlyThatOne(t *testing.T) {
	// Another control enabled next to the quota: with no pipeline its rules
	// would read an empty one, and none of its findings may be kept.
	conf := memberQuotaOnlyConf(t, "http://unused.invalid", "      ownerMax: 3\n")
	enabled := true
	conf.PlumberConfig.GitLab.Controls.BranchMustBeProtected = &configuration.BranchProtectionControlConfig{Enabled: &enabled}
	conf.PlumberConfig.GitLab.Controls.PipelineMustNotIncludeHardcodedJobs = &configuration.HardcodedJobsControlConfig{Enabled: &enabled}

	result := &AnalysisResult{}
	known := &gitlab.GitlabMembersAnalysisData{Known: true, Counts: gitlab.MemberCounts{Owners: 5, Total: 5}}
	attachMemberQuotaOnly(logrus.NewEntry(logrus.New()), conf, &gitlab.Project{DefaultBranch: "main"}, known, result)

	if len(result.Findings) != 1 || result.Findings[0].Code != "ISSUE-507" {
		t.Fatalf("want exactly the ISSUE-507 finding, got %+v", result.Findings)
	}
	if result.MembersData != known {
		t.Errorf("MembersData must be set on the result")
	}
}

// An INVALID CI file is the other limited analysis (CiValid false, CiMissing
// false): the member quota verdict is still given.
func TestMemberQuotaEvaluatesOnProjectWithInvalidCIFile(t *testing.T) {
	srv := ciLessServer(t, func(r *gitlabRecorder) { r.invalidCI = true })
	result, err := RunAnalysis(memberQuotaOnlyConf(t, srv.URL, "      ownerMax: 3\n"))
	if err != nil {
		t.Fatalf("analysis failed: %v", err)
	}
	if result.CiValid || result.CiMissing {
		t.Fatalf("precondition: want an invalid (not missing) CI file, got CiValid=%v CiMissing=%v", result.CiValid, result.CiMissing)
	}
	found := 0
	for _, f := range result.Findings {
		if f.Code == "ISSUE-507" {
			found++
		}
	}
	if found != 1 {
		t.Fatalf("want one ISSUE-507 finding with an invalid CI file, got %d (%+v)", found, result.Findings)
	}
}

// A full platform run cannot reach the limited path with these fakes (the
// snapshot supplies the merged configuration, so CI collection is not
// limited): the case is built by a direct helper call below, the way
// TestAttachMemberQuotaOnlyServedLaneNoBoundIsConfigRequired is.
// Limited path, platform mode: the full path reports lane_not_served for a
// snapshot that predates the members lane
// (TestPlatformRunWithoutMembersLaneAbstains), but this early return never
// reaches markPlatformLaneGaps. An engaged run, a snapshot with no members lane, no data.
func TestAttachMemberQuotaOnlyEngagedRunWithoutLaneIsLaneNotServed(t *testing.T) {
	conf := memberQuotaOnlyConf(t, "http://unused.invalid", "      ownerMax: 3\n")
	run := platformSnapshot(t, "0123456789abcdef0123456789abcdef01234567")
	run.Context.Snapshot.Data.Members = nil
	conf.PlatformRun = run
	result := &AnalysisResult{}
	attachMemberQuotaOnly(logrus.NewEntry(logrus.New()), conf, &gitlab.Project{DefaultBranch: "main"}, nil, result)
	if got := result.NotEvaluable[controlProjectMemberQuota]; got != ReasonLaneNotServed {
		t.Errorf("NotEvaluable[%s] = %q, want %q", controlProjectMemberQuota, got, ReasonLaneNotServed)
	}
	if len(result.NotEvaluable) != 1 {
		t.Errorf("only the quota control may be marked: %v", result.NotEvaluable)
	}
}

// Standalone with nothing recorded: collection_failed; a reason already
// recorded stands.
func TestAttachMemberQuotaOnlyUnreadReason(t *testing.T) {
	conf := memberQuotaOnlyConf(t, "http://unused.invalid", "      ownerMax: 3\n")
	bare := &AnalysisResult{}
	attachMemberQuotaOnly(logrus.NewEntry(logrus.New()), conf, &gitlab.Project{DefaultBranch: "main"}, nil, bare)
	if got := bare.NotEvaluable[controlProjectMemberQuota]; got != ReasonCollectionFailed {
		t.Errorf("unmarked = %q, want %q", got, ReasonCollectionFailed)
	}
	pre := &AnalysisResult{}
	pre.MarkNotEvaluable(controlProjectMemberQuota, ReasonLaneNotCollected)
	attachMemberQuotaOnly(logrus.NewEntry(logrus.New()), conf, &gitlab.Project{DefaultBranch: "main"}, nil, pre)
	if got := pre.NotEvaluable[controlProjectMemberQuota]; got != ReasonLaneNotCollected {
		t.Errorf("first reason must win, got %q", got)
	}
}

func TestDecidedOffPipeline(t *testing.T) {
	marked := &AnalysisResult{NotEvaluable: map[string]string{controlProjectMemberQuota: ReasonCollectionFailed}}
	otherMarked := &AnalysisResult{NotEvaluable: map[string]string{"branchMustBeProtected": ReasonCollectionFailed}}
	known := &AnalysisResult{MembersData: &gitlab.GitlabMembersAnalysisData{Known: true}}
	unknown := &AnalysisResult{MembersData: &gitlab.GitlabMembersAnalysisData{Known: false}}
	cases := []struct {
		name string
		r    *AnalysisResult
		ctrl string
		want bool
	}{
		{"marked and counts unknown", marked, controlProjectMemberQuota, true},
		{"another control name", marked, "branchMustBeProtected", false},
		{"nil result", nil, controlProjectMemberQuota, false},
		{"known counts", known, controlProjectMemberQuota, true},
		{"unknown counts, nothing marked", unknown, controlProjectMemberQuota, false},
		{"nothing at all", &AnalysisResult{}, controlProjectMemberQuota, false},
		{"only another control marked", otherMarked, controlProjectMemberQuota, false},
	}
	for _, c := range cases {
		if got := c.r.DecidedOffPipeline(c.ctrl); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// A limited analysis must leave the member quota control alone when the run
// does not cover it: disabled in the config, excluded by --skip-controls, or
// left out of --controls. Marking it collection_failed would report a failed
// collection for a control nobody asked for.
func TestMemberQuotaLimitedPathInactiveControlIsNotMarked(t *testing.T) {
	disabled := false
	cases := []struct {
		name   string
		mutate func(*configuration.Configuration)
	}{
		{"disabled in the config", func(c *configuration.Configuration) {
			c.PlumberConfig.GetNumberOfProjectMembersMustRespectQuotaConfig().Enabled = &disabled
		}},
		{"skipped by --skip-controls", func(c *configuration.Configuration) {
			c.SkipControlsFilter = []string{controlProjectMemberQuota}
		}},
		{"not listed in --controls", func(c *configuration.Configuration) {
			c.ControlsFilter = []string{"branchMustBeProtected"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := ciLessServer(t, func(r *gitlabRecorder) { r.noCIFile = true })
			conf := memberQuotaOnlyConf(t, srv.URL, "      ownerMax: 3\n")
			tc.mutate(conf)
			result, err := RunAnalysis(conf)
			if err != nil {
				t.Fatalf("analysis failed: %v", err)
			}
			if got, marked := result.NotEvaluable[controlProjectMemberQuota]; marked {
				t.Errorf("NotEvaluable[%s] = %q, want no mark", controlProjectMemberQuota, got)
			}
			for _, f := range result.Findings {
				if f.Code == "ISSUE-507" {
					t.Errorf("want no ISSUE-507 finding, got %+v", f)
				}
			}
		})
	}
}
