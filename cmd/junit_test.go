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
	// ISSUE-701 belongs to a GitHub control; using the matching catalog is
	// what makes the finding part of a suite instead of a cross-provider one.
	p := &provider.GitHubProvider{}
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
				found = true
			}
		}
	}
	if !found {
		t.Errorf("failure body did not survive the round trip:\n%s", data)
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

func TestJUnitCaseName_FirstLineTruncatedAndDismissed(t *testing.T) {
	long := strings.Repeat("x", 100) + "\nsecond line is dropped"
	f := opaengine.Finding{Code: "ISSUE-701", Message: long, Dismissed: true}
	name := junitCaseName(f)

	if strings.Contains(name, "\n") || strings.Contains(name, "second line") {
		t.Errorf("name kept the second line: %q", name)
	}
	if runes := []rune(name); len(runes) > junitNameMax+len("ISSUE-701:  (dismissed)")+1 {
		t.Errorf("name not truncated: %q", name)
	}
	if !strings.HasPrefix(name, "ISSUE-701: ") || !strings.HasSuffix(name, " (dismissed)") {
		t.Errorf("name = %q, want code prefix and (dismissed) marker", name)
	}
}

func TestJUnitDocument_MarksDegradedRun(t *testing.T) {
	doc := buildJUnitDocument(nil, &control.AnalysisResult{CiValid: true, DataCollectionDegraded: true})
	if doc.Properties == nil || len(doc.Properties.Properties) != 1 {
		t.Fatalf("properties = %+v, want one degraded property", doc.Properties)
	}
	p := doc.Properties.Properties[0]
	if p.Name != "degraded" || p.Value != "true" {
		t.Errorf("property = %+v, want degraded=true", p)
	}
}
