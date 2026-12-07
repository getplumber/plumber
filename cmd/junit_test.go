package cmd

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/control"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/provider"
)

func TestBuildJUnitDocument_ControlCasesAndCounts(t *testing.T) {
	entries := []control.ControlEntry{
		{DisplayName: "Actions must be pinned", ControlName: "actionsMustBePinnedByCommitSha"},
		{DisplayName: "Clean control", ControlName: "cleanControl"},
		{DisplayName: "Disabled control", ControlName: "disabledControl", Skipped: true},
		{DisplayName: "Unreadable control", ControlName: "unreadableControl"},
	}
	findings := []opaengine.Finding{
		{
			Code: "ISSUE-701", Message: "unpinned action", File: ".github/workflows/ci.yml", Line: 12,
			URL: "https://github.com/acme/repo/blob/abc123/.github/workflows/ci.yml#L12",
		},
		// Same code and message at another location: GitLab drops duplicate
		// test names, so the renderer must disambiguate them.
		{Code: "ISSUE-701", Message: "unpinned action", File: ".github/workflows/other.yml", Line: 9},
		// A code outside the registry still has to be surfaced.
		{Code: "ISSUE-999", Message: "unregistered code"},
	}
	result := &control.AnalysisResult{
		CiValid:      true,
		Findings:     findings,
		NotEvaluable: map[string]string{"unreadableControl": "API returned 403"},
	}

	doc := buildJUnitDocument(entries, result)

	if len(doc.Suites) != len(entries)+1 {
		t.Fatalf("suites = %d, want %d (one per control plus uncategorized)", len(doc.Suites), len(entries)+1)
	}
	for i, want := range []string{"Actions must be pinned", "Clean control", "Disabled control", "Unreadable control", junitUncategorized} {
		if doc.Suites[i].Name != want {
			t.Errorf("suite %d name = %q, want %q", i, doc.Suites[i].Name, want)
		}
	}

	// Failing control: one failing testcase per finding, with the issue code
	// as the failure type and all the context in the CDATA body.
	fail := doc.Suites[0]
	if fail.Tests != 2 || fail.Failures != 2 || fail.Skipped != 0 {
		t.Errorf("failing suite counts = tests %d / failures %d / skipped %d, want 2/2/0", fail.Tests, fail.Failures, fail.Skipped)
	}
	if fail.TestCases[0].Failure == nil {
		t.Fatal("first testcase has no <failure>")
	}
	if got := fail.TestCases[0].Failure.Type; got != "ISSUE-701" {
		t.Errorf("failure type = %q, want ISSUE-701", got)
	}
	if got := fail.TestCases[0].File; got != ".github/workflows/ci.yml" {
		t.Errorf("testcase file = %q", got)
	}
	body := fail.TestCases[0].Failure.Body
	for _, want := range []string{"unpinned action", "Remediation:", "Documentation:", findDocURL("ISSUE-701"), "Source: https://github.com/acme/repo/blob/abc123/"} {
		if !strings.Contains(body, want) {
			t.Errorf("failure body missing %q:\n%s", want, body)
		}
	}
	if fail.TestCases[0].Name == fail.TestCases[1].Name {
		t.Errorf("duplicate testcase names were not disambiguated: %q", fail.TestCases[0].Name)
	}
	if fail.TestCases[1].File != ".github/workflows/other.yml" {
		t.Errorf("second testcase file = %q", fail.TestCases[1].File)
	}

	// Clean control: one passing case, neither failure nor skipped.
	clean := doc.Suites[1]
	if clean.Tests != 1 || clean.Failures != 0 || clean.Skipped != 0 {
		t.Errorf("clean suite counts = %d/%d/%d, want 1/0/0", clean.Tests, clean.Failures, clean.Skipped)
	}
	if clean.TestCases[0].Failure != nil || clean.TestCases[0].Skipped != nil {
		t.Errorf("clean case should have no failure/skipped element: %+v", clean.TestCases[0])
	}
	if !strings.Contains(clean.TestCases[0].Name, junitPassingCase) {
		t.Errorf("clean case name = %q, want it to contain %q", clean.TestCases[0].Name, junitPassingCase)
	}

	// Skipped and not-evaluable controls are never reported as passes.
	if s := doc.Suites[2].TestCases[0].Skipped; s == nil || s.Body != "disabled in configuration" {
		t.Errorf("disabled control skipped element = %+v", s)
	}
	if s := doc.Suites[3].TestCases[0].Skipped; s == nil || !strings.Contains(s.Body, "API returned 403") {
		t.Errorf("not-evaluable control skipped element = %+v", s)
	}
	if doc.Suites[4].TestCases[0].Failure == nil || doc.Suites[4].TestCases[0].Failure.Type != "ISSUE-999" {
		t.Errorf("uncategorized finding not surfaced: %+v", doc.Suites[4].TestCases[0])
	}

	// Root counts are the sum of the suites, so the MR widget's totals match.
	if doc.Tests != 6 || doc.Failures != 3 || doc.Skipped != 2 || doc.Errors != 0 {
		t.Errorf("root counts = tests %d / failures %d / skipped %d / errors %d, want 6/3/2/0", doc.Tests, doc.Failures, doc.Skipped, doc.Errors)
	}
}

func findDocURL(code string) string {
	info := control.LookupCode(control.ErrorCode(code))
	if info == nil {
		return ""
	}
	return info.DocURL
}

func TestJUnitFailureBody_IsEscapedValidXML(t *testing.T) {
	// A body with markup and a literal CDATA terminator must serialize to
	// well-formed XML and round-trip through a conformant parser unchanged.
	in := "fix <script>]]>then continue & more"
	doc := junitTestSuites{Name: "Plumber", Time: "0", Suites: []junitTestSuite{{
		Name: "suite", Time: "0", TestCases: []junitTestCase{{
			Name: "case", ClassName: "suite", Failure: &junitFailure{Type: "ISSUE-701", Body: in},
		}},
	}}}
	data, err := xml.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(data), "<![CDATA[") {
		t.Errorf("body must not use CDATA (Go's decoder does not round-trip split sections):\n%s", data)
	}
	var round junitTestSuites
	if err := xml.Unmarshal(data, &round); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, data)
	}
	if got := round.Suites[0].TestCases[0].Failure.Body; got != in {
		t.Errorf("body = %q, want %q", got, in)
	}
}

func TestWriteJUnitToFile_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "plumber-junit.xml")
	result := &control.AnalysisResult{
		CiValid: true,
		Findings: []opaengine.Finding{{
			Code: "ISSUE-701", Message: "unpinned action ]]> watch out", File: "ci.yml", Line: 3,
		}},
	}
	// ISSUE-701 belongs to a GitHub control, which the GitLab catalog does
	// not list: the finding must land in the uncategorized suite as a
	// failure rather than be dropped, even with every GitLab control off.
	p := &provider.GitLabProvider{}
	conf := &configuration.Configuration{PlumberConfig: noControlsPC(t)}

	if err := writeJUnitToFile(p, result, conf, path, nil); err != nil {
		t.Fatalf("write junit: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read junit: %v", err)
	}
	if !strings.HasPrefix(string(data), xml.Header) {
		t.Errorf("missing XML declaration: %q", string(data)[:min(len(data), 64)])
	}
	var doc junitTestSuites
	if err := xml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("junit is not valid XML: %v\n%s", err, data)
	}
	found := false
	for _, s := range doc.Suites {
		for _, tc := range s.TestCases {
			if tc.Failure != nil && strings.Contains(tc.Failure.Body, "unpinned action ]]> watch out") {
				found = s.Name == junitUncategorized
			}
		}
	}
	if !found {
		t.Errorf("failure body did not survive the round trip in the uncategorized suite:\n%s", data)
	}
}

func TestBuildJUnitDocument_EmptyDocumentIsValid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.xml")
	doc := buildJUnitDocument(nil, &control.AnalysisResult{CiValid: true})
	if len(doc.Suites) != 0 || doc.Tests != 0 {
		t.Fatalf("empty document has suites/cases: %+v", doc)
	}

	var buf strings.Builder
	buf.WriteString(xml.Header)
	data, err := xml.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal empty document: %v", err)
	}
	buf.Write(data)
	if err := os.WriteFile(path, []byte(buf.String()), 0o644); err != nil {
		t.Fatalf("write empty document: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read empty document: %v", err)
	}
	var round junitTestSuites
	if err := xml.Unmarshal(raw, &round); err != nil {
		t.Fatalf("empty document is not a valid <testsuites>: %v\n%s", err, raw)
	}
}

func TestJUnitReport_WrittenUnderNoControls(t *testing.T) {
	old := junitFile
	t.Cleanup(func() { junitFile = old })
	junitFile = filepath.Join(t.TempDir(), "plumber-junit.xml")

	pc := noControlsPC(t)
	result := &control.AnalysisResult{CiValid: true, ProjectPath: "group/project"}
	p := &provider.GitLabProvider{}
	conf := &configuration.Configuration{PlumberConfig: pc, NoControls: true}

	if err := writeOutputsWithProvider(p, result, conf, buildComplianceSummary(p, result, conf), nil, nil); err != nil {
		t.Fatalf("write outputs: %v", err)
	}
	data, err := os.ReadFile(junitFile)
	if err != nil {
		t.Fatalf("--no-controls must still write a JUnit artifact: %v", err)
	}
	var doc junitTestSuites
	if err := xml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("junit is not valid XML: %v", err)
	}
	if doc.Skipped == 0 || doc.Skipped != doc.Tests || doc.Failures != 0 {
		t.Errorf("no-controls counts = tests %d / skipped %d / failures %d, want all skipped and no failures", doc.Tests, doc.Skipped, doc.Failures)
	}
	for _, s := range doc.Suites {
		for _, tc := range s.TestCases {
			if tc.Skipped == nil {
				t.Errorf("control %q reported a verdict under --no-controls", s.Name)
			}
		}
	}
	for _, flag := range inertFlagsUnderNoControls() {
		if flag == "--junit" {
			t.Error("--junit is written under --no-controls and must not be named as inert")
		}
	}
}

func TestJUnitFlagAndEnvWiring(t *testing.T) {
	if analyzeCmd.Flags().Lookup("junit") == nil {
		t.Error("--junit flag is not registered on analyze")
	}
	if got := envKeys["junit"]; got != "PLUMBER_ANALYZE_JUNIT" {
		t.Errorf("junit env key = %q, want PLUMBER_ANALYZE_JUNIT", got)
	}
}

// A control marked not-evaluable keeps its findings for a policy evaluation
// failure (#489). The failure must not make the widget read as a clean pass:
// StatusFor must win and a skipped case must sit beside the failures, the
// same posture CSV's single `error` row carries.
func TestJUnitNotEvaluableWithFindingsEmitsFailuresAndSkipped(t *testing.T) {
	entries := []control.ControlEntry{{
		DisplayName: "Actions must be pinned", ControlName: "actionsMustBePinnedByCommitSha",
	}}
	result := &control.AnalysisResult{
		CiValid:      true,
		Findings:     []opaengine.Finding{{Code: "ISSUE-701", Message: "unpinned action"}},
		NotEvaluable: map[string]string{"actionsMustBePinnedByCommitSha": "policy evaluation failed"},
	}

	s := buildJUnitDocument(entries, result).Suites[0]
	if s.Failures != 1 || s.Skipped != 1 || s.Tests != 2 {
		t.Fatalf("counts = tests %d / failures %d / skipped %d, want 2/1/1", s.Tests, s.Failures, s.Skipped)
	}
	if s.TestCases[0].Failure == nil {
		t.Error("finding of a not-evaluable control lost its <failure>")
	}
	skipped := s.TestCases[1].Skipped
	if skipped == nil || !strings.Contains(skipped.Body, "policy evaluation failed") {
		t.Errorf("skipped case = %+v, want the not-evaluable reason", skipped)
	}
}

// The error reason must come from csvStatusReason so CSV and JUnit agree,
// including the DegradedReasons fallback for a control with no own reason.
func TestJUnitErrorReasonMatchesCSV(t *testing.T) {
	e := control.ControlEntry{DisplayName: "Protected branches", ControlName: "branchMustBeProtected"}
	result := &control.AnalysisResult{CiValid: true, DegradedReasons: []string{"branch protection fetch failed: 403"}}
	want := csvStatusReason(control.StatusError, e, result)

	s := buildJUnitDocument([]control.ControlEntry{e}, result).Suites[0]
	got := s.TestCases[0].Skipped
	if got == nil || got.Body != want {
		t.Errorf("skipped body = %+v, want csvStatusReason %q", got, want)
	}
}

func TestJUnitCaseName_FirstLineTruncated(t *testing.T) {
	long := strings.Repeat("x", 100) + "\nsecond line is dropped"
	f := opaengine.Finding{Code: "ISSUE-701", Message: long, Fingerprint: "0123456789abcdef", Dismissed: true}
	name := junitCaseName(f)

	if strings.Contains(name, "\n") || strings.Contains(name, "second line") {
		t.Errorf("name kept the second line: %q", name)
	}
	if runes := []rune(name); len(runes) > junitNameMax+len("ISSUE-701:  [01234567]")+1 {
		t.Errorf("name not truncated: %q", name)
	}
	if !strings.HasPrefix(name, "ISSUE-701: ") || !strings.HasSuffix(name, " [01234567]") {
		t.Errorf("name = %q, want code prefix and fingerprint suffix", name)
	}
	if strings.Contains(name, "dismissed") {
		t.Errorf("name = %q, dismissal must not change the name GitLab matches on", name)
	}
}

// GitLab matches base and head test cases by name. A new finding with the
// same code and message, arriving first, must not rename the existing ones;
// messages that differ only past the truncation must still get distinct names.
func TestJUnitCaseNames_StableAcrossRuns(t *testing.T) {
	entries := []control.ControlEntry{{DisplayName: "Actions must be pinned", ControlName: "actionsMustBePinnedByCommitSha"}}
	ci := opaengine.Finding{Code: "ISSUE-701", Message: "unpinned action", File: "ci.yml", Line: 3, Fingerprint: "aaaaaaaa11111111"}
	other := opaengine.Finding{Code: "ISSUE-701", Message: "unpinned action", File: "other.yml", Line: 9, Fingerprint: "bbbbbbbb22222222"}
	added := opaengine.Finding{Code: "ISSUE-701", Message: "unpinned action", File: "a.yml", Line: 1, Fingerprint: "cccccccc33333333"}

	names := func(findings ...opaengine.Finding) map[string]string {
		byFile := map[string]string{}
		for _, tc := range buildJUnitDocument(entries, &control.AnalysisResult{CiValid: true, Findings: findings}).Suites[0].TestCases {
			byFile[tc.File] = tc.Name
		}
		return byFile
	}
	base := names(ci, other)
	head := names(added, ci, other)
	for _, file := range []string{"ci.yml", "other.yml"} {
		if base[file] != head[file] {
			t.Errorf("%s renamed between runs: %q -> %q", file, base[file], head[file])
		}
	}

	// Without a fingerprint, messages that differ only past the truncation
	// fall back to file:line instead of an order-based counter.
	prefix := strings.Repeat("p", junitNameMax)
	doc := buildJUnitDocument(entries, &control.AnalysisResult{CiValid: true, Findings: []opaengine.Finding{
		{Code: "ISSUE-701", Message: prefix + " job-a", File: "ci.yml", Line: 3},
		{Code: "ISSUE-701", Message: prefix + " job-b", File: "ci.yml", Line: 7},
	}})
	got := []string{doc.Suites[0].TestCases[0].Name, doc.Suites[0].TestCases[1].Name}
	if !strings.HasSuffix(got[0], "(ci.yml:3)") || !strings.HasSuffix(got[1], "(ci.yml:7)") {
		t.Errorf("unstamped findings should fall back to file:line, got %q", got)
	}
}

// A dismissed finding is a skipped case, not a failure, so the widget's
// failed count leaves out what the platform has suppressed.
func TestJUnitDismissedFindingIsSkipped(t *testing.T) {
	entries := []control.ControlEntry{{DisplayName: "Actions must be pinned", ControlName: "actionsMustBePinnedByCommitSha"}}
	result := &control.AnalysisResult{CiValid: true, Findings: []opaengine.Finding{
		{Code: "ISSUE-701", Message: "open one", Fingerprint: "aaaaaaaa11111111"},
		{Code: "ISSUE-701", Message: "dismissed one", Fingerprint: "bbbbbbbb22222222", Dismissed: true},
	}}

	doc := buildJUnitDocument(entries, result)
	s := doc.Suites[0]
	if s.Tests != 2 || s.Failures != 1 || s.Skipped != 1 {
		t.Fatalf("counts = tests %d / failures %d / skipped %d, want 2/1/1", s.Tests, s.Failures, s.Skipped)
	}
	dismissed := s.TestCases[1]
	if dismissed.Failure != nil || dismissed.Skipped == nil {
		t.Fatalf("dismissed case = %+v, want <skipped> only", dismissed)
	}
	if !strings.Contains(dismissed.Skipped.Body, junitDismissed) || !strings.Contains(dismissed.Skipped.Body, "dismissed one") {
		t.Errorf("dismissed body = %q, want the reason and the finding detail", dismissed.Skipped.Body)
	}
}

// A control turned off in the configuration reports only its skipped case,
// as CSV writes only its summary row, even when the result holds findings.
func TestJUnitSkippedControlEmitsNoFailures(t *testing.T) {
	entries := []control.ControlEntry{{DisplayName: "Actions must be pinned", ControlName: "actionsMustBePinnedByCommitSha", Skipped: true}}
	result := &control.AnalysisResult{CiValid: true, Findings: []opaengine.Finding{{Code: "ISSUE-701", Message: "unpinned action"}}}

	s := buildJUnitDocument(entries, result).Suites
	if len(s) != 1 {
		t.Fatalf("suites = %d, want 1 (a skipped control's finding is not uncategorized)", len(s))
	}
	if s[0].Tests != 1 || s[0].Skipped != 1 || s[0].Failures != 0 {
		t.Errorf("counts = tests %d / failures %d / skipped %d, want 1/0/1", s[0].Tests, s[0].Failures, s[0].Skipped)
	}
}

// A finding whose control is registered but absent from entries (the other
// provider's catalog, or a control no applied policy declares) is kept in
// the uncategorized suite, not dropped.
func TestJUnitFindingOutsideCatalogIsUncategorized(t *testing.T) {
	entries := []control.ControlEntry{{DisplayName: "Clean control", ControlName: "cleanControl"}}
	result := &control.AnalysisResult{CiValid: true, Findings: []opaengine.Finding{{Code: "ISSUE-701", Message: "unpinned action"}}}

	doc := buildJUnitDocument(entries, result)
	if len(doc.Suites) != 2 || doc.Suites[1].Name != junitUncategorized {
		t.Fatalf("suites = %+v, want the control plus %q", doc.Suites, junitUncategorized)
	}
	if tc := doc.Suites[1].TestCases[0]; tc.Failure == nil || tc.Failure.Type != "ISSUE-701" {
		t.Errorf("finding outside the catalog not surfaced: %+v", tc)
	}
	if doc.Failures != 1 {
		t.Errorf("root failures = %d, want 1", doc.Failures)
	}
}

func TestBuildJUnitDocument_NilResult(t *testing.T) {
	doc := buildJUnitDocument([]control.ControlEntry{{DisplayName: "Clean control", ControlName: "cleanControl"}}, nil)
	if len(doc.Suites) != 0 || doc.Tests != 0 {
		t.Errorf("nil result produced suites: %+v", doc)
	}
}

// The degraded marker sits on each <testsuite>: the common JUnit schema
// allows <properties> there and not under the root <testsuites>.
func TestJUnitDocument_MarksDegradedRun(t *testing.T) {
	entries := []control.ControlEntry{{DisplayName: "Clean control", ControlName: "cleanControl"}}
	doc := buildJUnitDocument(entries, &control.AnalysisResult{CiValid: true, DataCollectionDegraded: true})
	props := doc.Suites[0].Properties
	if props == nil || len(props.Properties) != 1 {
		t.Fatalf("properties = %+v, want one degraded property", props)
	}
	p := props.Properties[0]
	if p.Name != "degraded" || p.Value != "true" {
		t.Errorf("property = %+v, want degraded=true", p)
	}

	data, err := xml.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Index(string(data), "<properties>") < strings.Index(string(data), "<testsuite ") {
		t.Errorf("<properties> must be inside <testsuite>, not under the root:\n%s", data)
	}
}
