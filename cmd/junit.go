package cmd

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"os"
	"strings"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/control"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/provider"
)

// JUnit XML output for GitLab's `artifacts:reports:junit`, surfaced in the
// merge request "Test summary" widget. The format is deliberately written
// with encoding/xml: GitLab parses a small subset of JUnit (testcase
// classname/name/file, and the content of failure/error/skipped), and a
// dependency on a full JUnit library would add supply-chain surface for no
// benefit here.
//
// Shape:
//   - one <testsuite> per control, in the provider catalog's display order;
//   - one <testcase> per finding, with a <failure> carrying the issue code
//     as its type and the message, remediation, documentation and source
//     link as content;
//   - a clean control gets a single passing <testcase>, so an empty suite
//     still shows up in the widget;
//   - a skipped or not-evaluable control gets a single <testcase> with a
//     <skipped> element, explaining why. Reporting a false pass there would
//     be worse than reporting nothing.
//
// Even a run with no controls writes a valid (empty) <testsuites> document,
// so a GitLab artifact upload never fails with "missing report".

const (
	junitRootName       = "Plumber"
	junitUncategorized  = "Uncategorized findings"
	junitPassingCase    = "ok"
	junitSkippedCase    = "skipped"
	junitNotEvaluable   = "could not verify"
	junitDefaultDocBase = "https://getplumber.io/docs/cli/issues/"
)

// junitTestSuites is the document root. GitLab ignores the count attributes
// on the suites but other JUnit consumers do not, so they are kept accurate.
type junitTestSuites struct {
	XMLName  xml.Name         `xml:"testsuites"`
	Name     string           `xml:"name,attr"`
	Tests    int              `xml:"tests,attr"`
	Failures int              `xml:"failures,attr"`
	Errors   int              `xml:"errors,attr"`
	Skipped  int              `xml:"skipped,attr"`
	Time     string           `xml:"time,attr"`
	Suites   []junitTestSuite `xml:"testsuite"`
}

type junitTestSuite struct {
	Name      string          `xml:"name,attr"`
	Tests     int             `xml:"tests,attr"`
	Failures  int             `xml:"failures,attr"`
	Errors    int             `xml:"errors,attr"`
	Skipped   int             `xml:"skipped,attr"`
	Time      string          `xml:"time,attr"`
	TestCases []junitTestCase `xml:"testcase"`
}

type junitTestCase struct {
	Name      string        `xml:"name,attr"`
	ClassName string        `xml:"classname,attr"`
	File      string        `xml:"file,attr,omitempty"`
	Time      string        `xml:"time,attr,omitempty"`
	Failure   *junitFailure `xml:"failure,omitempty"`
	Skipped   *junitSkipped `xml:"skipped,omitempty"`
}

type junitFailure struct {
	Type    string `xml:"type,attr,omitempty"`
	Message string `xml:"message,attr,omitempty"`
	// Body is the failure detail (message, remediation, documentation, source
	// link). Emitted as character data: encoding/xml escapes `<`, `>` and `&`,
	// so a remediation containing markdown, YAML or a literal "]]>" is always
	// well-formed and round-trips through any conformant XML parser (GitLab's
	// included). CDATA would need manual "]]>" splitting that Go's own decoder
	// does not round-trip, so it is deliberately not used.
	Body string `xml:",chardata"`
}

type junitSkipped struct {
	Message string `xml:"message,attr,omitempty"`
	// GitLab reads the element content, not the attribute, as the reason.
	Body string `xml:",chardata"`
}

// junitUniqueName keeps testcase names unique within the report: GitLab
// ignores a testcase whose name it has already seen, so two findings with
// the same code and message at different locations would otherwise collapse
// into one row in the widget.
func junitUniqueName(base string, used map[string]bool) string {
	name := base
	for n := 2; used[name]; n++ {
		name = fmt.Sprintf("%s (#%d)", base, n)
	}
	used[name] = true
	return name
}

// junitFailureBody assembles the text GitLab shows when a test case is
// expanded: what was found, how to fix it, where to read more, and the
// source pointer the location linker put on the finding.
func junitFailureBody(f opaengine.Finding) string {
	info := control.LookupCode(control.ErrorCode(f.Code))
	docURL := ""
	remediation := ""
	if info != nil {
		docURL = info.DocURL
		remediation = info.RemediationFor(control.NestedRemediationApplies(reasonsArrayToStrings(f.Data["via"])))
	}
	if docURL == "" && f.Code != "" {
		docURL = junitDefaultDocBase + f.Code
	}

	var b strings.Builder
	if f.Message != "" {
		b.WriteString(f.Message)
	}
	if remediation != "" {
		if b.Len() > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString("Remediation: " + remediation)
	}
	if docURL != "" {
		if b.Len() > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString("Documentation: " + docURL)
	}
	// In CI this is a blob URL anchored to the analysed commit; locally it is
	// an absolute file:line reference. Both are useful, and neither is a
	// broken link in the widget (unlike GLSAST, JUnit has no link whitelist).
	if f.URL != "" {
		if b.Len() > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString("Source: " + f.URL)
	}
	return b.String()
}

// junitSkipReason mirrors the other per-control artifacts (CSV, OCSF): a
// skipped control says why it was skipped, and one that could not be
// evaluated says so instead of silently reading as a clean pass.
func junitSkipReason(e control.ControlEntry, result *control.AnalysisResult) string {
	if e.Skipped {
		if e.SkipReason != "" {
			return e.SkipReason
		}
		return "disabled in configuration"
	}
	reason := ""
	if result != nil {
		reason, _ = result.NotEvaluableReason(e.ControlName)
	}
	if reason == "" {
		reason = "control did not fully evaluate"
	}
	return junitNotEvaluable + ": " + reason
}

// junitSuite runs one control's verdict into a suite. Findings win over a
// skipped/error status: a violation found on partial data is still a
// violation and must not be hidden behind a <skipped> element.
func junitSuite(e control.ControlEntry, findings []opaengine.Finding, result *control.AnalysisResult, used map[string]bool) junitTestSuite {
	suite := junitTestSuite{
		Name:      e.DisplayName,
		Time:      "0",
		TestCases: make([]junitTestCase, 0, max(1, len(findings))),
	}
	if len(findings) > 0 {
		for _, f := range findings {
			name := f.Code
			if f.Message != "" {
				name += ": " + f.Message
			}
			if name == "" {
				name = junitUncategorized
			}
			suite.TestCases = append(suite.TestCases, junitTestCase{
				Name:      junitUniqueName(name, used),
				ClassName: e.DisplayName,
				File:      reportFilePath(f.File),
				Time:      "0",
				Failure: &junitFailure{
					Type:    f.Code,
					Message: f.Message,
					Body:    junitFailureBody(f),
				},
			})
		}
		return suite
	}

	status := control.StatusFor(e, result, 0)
	switch status {
	case control.StatusSkipped, control.StatusError:
		reason := junitSkipReason(e, result)
		suite.TestCases = append(suite.TestCases, junitTestCase{
			Name:      junitUniqueName(e.DisplayName+": "+junitSkippedCase, used),
			ClassName: e.DisplayName,
			Time:      "0",
			Skipped:   &junitSkipped{Message: reason, Body: reason},
		})
	default:
		suite.TestCases = append(suite.TestCases, junitTestCase{
			Name:      junitUniqueName(e.DisplayName+": "+junitPassingCase, used),
			ClassName: e.DisplayName,
			Time:      "0",
		})
	}
	return suite
}

// buildJUnitDocument turns the run's per-control catalog and flat findings
// into a JUnit document. entries comes from outputControlEntries so platform
// mode describes the applied policies' controls, exactly as CSV and OCSF do.
func buildJUnitDocument(entries []control.ControlEntry, result *control.AnalysisResult) junitTestSuites {
	findingsByControl := control.FindingsByControl(result.Findings)
	doc := junitTestSuites{
		Name:   junitRootName,
		Time:   "0",
		Suites: make([]junitTestSuite, 0, len(entries)+1),
	}
	usedNames := map[string]bool{}

	for _, e := range entries {
		doc.Suites = append(doc.Suites, junitSuite(e, findingsByControl[e.ControlName], result, usedNames))
	}
	// A finding whose code is not in the registry has no control to group
	// under. Surface it in a trailing suite rather than dropping it: every
	// other finding-derived artifact keeps such findings too.
	if uncategorized := findingsByControl[""]; len(uncategorized) > 0 {
		doc.Suites = append(doc.Suites, junitSuite(
			control.ControlEntry{DisplayName: junitUncategorized, ControlName: ""},
			uncategorized, result, usedNames,
		))
	}

	for i := range doc.Suites {
		s := &doc.Suites[i]
		s.Tests = len(s.TestCases)
		doc.Tests += s.Tests
		for _, tc := range s.TestCases {
			if tc.Failure != nil {
				s.Failures++
				doc.Failures++
			}
			if tc.Skipped != nil {
				s.Skipped++
				doc.Skipped++
			}
		}
	}
	return doc
}

// writeJUnitToFile renders the analysis as JUnit XML and writes it to
// filePath. Unlike SARIF and GLSAST, JUnit has an honest form for a run that
// evaluated nothing: every control is reported as skipped, so --no-controls
// still produces a valid artifact rather than a misleading clean report.
func writeJUnitToFile(p provider.Provider, result *control.AnalysisResult, conf *configuration.Configuration, filePath string, runs []policyRun) error {
	entries, _ := outputControlEntries(p, conf, runs)
	doc := buildJUnitDocument(entries, result)

	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	enc := xml.NewEncoder(&buf)
	enc.Indent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return fmt.Errorf("encode junit report: %w", err)
	}
	if err := enc.Flush(); err != nil {
		return fmt.Errorf("flush junit report: %w", err)
	}
	if err := os.WriteFile(filePath, buf.Bytes(), 0o644); err != nil {
		return fmt.Errorf("write junit report file: %w", err)
	}
	return nil
}
