package control

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/getplumber/plumber/configuration"
)

// memberQuotaOnlyConf enables only the member quota control, with the given
// control block body, against the fake GitLab.
func memberQuotaOnlyConf(t *testing.T, serverURL, body string) *configuration.Configuration {
	t.Helper()
	yml := "version: \"2.0\"\ngitlab:\n  controls:\n    numberOfProjectMembersMustRespectQuota:\n      enabled: true\n" + body
	pc, _, _, err := configuration.LoadPlumberConfigFromBytes([]byte(yml), "member-quota-test")
	if err != nil {
		t.Fatalf("loading the test config: %v", err)
	}
	conf := configuration.NewDefaultConfiguration()
	conf.GitlabURL = serverURL
	conf.GitlabToken = "glpat-inventory"
	conf.ProjectPath = testProjectPath
	conf.HTTPClientTimeout = 10 * time.Second
	conf.GitlabRetryMaxRetries = 0
	conf.PlumberConfig = pc
	return conf
}

func fiveOwners() string {
	ms := make([]string, 0, 5)
	for i := 1; i <= 5; i++ {
		ms = append(ms, fmt.Sprintf(`{"id":%d,"username":"owner%d","name":"n","state":"active","access_level":50}`, i, i))
	}
	return "[" + strings.Join(ms, ",") + "]"
}

// Review of PR 504: the control reads the member listing, never the CI file,
// so a project with NO CI configuration (a limited analysis) must still get
// its verdict. Five owners against ownerMax: 3 is an ISSUE-507 finding there,
// not an `error` with no finding.
func TestMemberQuotaEvaluatesOnProjectWithoutCIFile(t *testing.T) {
	rec := &gitlabRecorder{sha: "0123456789abcdef0123456789abcdef01234567", noCIFile: true, membersBody: fiveOwners()}
	srv := httptest.NewServer(rec)
	defer srv.Close()

	result, err := RunAnalysis(memberQuotaOnlyConf(t, srv.URL, "      ownerMax: 3\n"))
	if err != nil {
		t.Fatalf("analysis failed: %v", err)
	}
	if !result.CiMissing && result.CiValid {
		t.Fatalf("precondition: the run must be a limited analysis (CiMissing=%v CiValid=%v)", result.CiMissing, result.CiValid)
	}
	found := 0
	for _, f := range result.Findings {
		if f.Code == "ISSUE-507" {
			found++
		}
	}
	if found != 1 {
		t.Fatalf("want exactly one ISSUE-507 finding on a project without a CI file, got %d (findings=%+v)", found, result.Findings)
	}
	if reason, marked := result.NotEvaluableReason(controlProjectMemberQuota); marked {
		t.Errorf("the control read its own data and must not be not_evaluable, got %q", reason)
	}
	entry := findControlEntry(t, GitLabControls(memberQuotaOnlyConf(t, srv.URL, "      ownerMax: 3\n").PlumberConfig), controlProjectMemberQuota)
	if got := StatusFor(entry, result, found); got != StatusFailed {
		t.Errorf("StatusFor = %q, want %q", got, StatusFailed)
	}
	// Other controls stay untouched: nothing but the quota finding appears.
	for _, f := range result.Findings {
		if f.Code != "ISSUE-507" {
			t.Errorf("a limited analysis must carry no finding besides the member quota one, got %+v", f)
		}
	}
}

// Within bounds on a project without a CI file: no finding, and the control
// reads as evaluated (passed), not error.
func TestMemberQuotaWithinBoundsWithoutCIFileIsPassed(t *testing.T) {
	rec := &gitlabRecorder{sha: "0123456789abcdef0123456789abcdef01234567", noCIFile: true, membersBody: fiveOwners()}
	srv := httptest.NewServer(rec)
	defer srv.Close()

	conf := memberQuotaOnlyConf(t, srv.URL, "      ownerMax: 5\n")
	result, err := RunAnalysis(conf)
	if err != nil {
		t.Fatalf("analysis failed: %v", err)
	}
	entry := findControlEntry(t, GitLabControls(conf.PlumberConfig), controlProjectMemberQuota)
	if got := StatusFor(entry, result, 0); got != StatusPassed {
		t.Errorf("StatusFor = %q, want %q", got, StatusPassed)
	}
}

// Enabled with no bound asserts nothing: the listing is not fetched at all
// (up to 20 pages for a verdict that cannot exist) and the control reports
// config_required.
func TestMemberQuotaWithNoBoundFetchesNoListing(t *testing.T) {
	rec := &gitlabRecorder{sha: "0123456789abcdef0123456789abcdef01234567", membersBody: fiveOwners()}
	srv := httptest.NewServer(rec)
	defer srv.Close()

	result, err := RunAnalysis(memberQuotaOnlyConf(t, srv.URL, ""))
	if err != nil {
		t.Fatalf("analysis failed: %v", err)
	}
	if n := membersAllRequestCount(rec); n != 0 {
		t.Errorf("no bound is set: members/all must not be called, got %d request(s)", n)
	}
	if got, _ := result.NotEvaluableReason(controlProjectMemberQuota); got != ReasonConfigRequired {
		t.Errorf("NotEvaluable[%s] = %q, want %q", controlProjectMemberQuota, got, ReasonConfigRequired)
	}
}
