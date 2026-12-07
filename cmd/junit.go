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
//   - a skipped control gets only a <testcase> with a <skipped> element
//     explaining why, the way CSV writes a single row for it: a control the
//     configuration turned off has no failures to report;
//   - a not-evaluable control gets the same skipped case, since reporting a
//     false pass there would be worse than reporting nothing. It can still
//     carry real findings (e.g. a policy evaluation failure, #489), so those
//     are emitted as failures NEXT TO the skipped case;
//   - a finding dismissed on the platform is a <skipped> case under its usual
//     name, so it leaves the failed count without changing identity;
//   - a finding whose control is not in the catalog (an unregistered code, a
//     code of the other provider, a control no applied policy declares) goes
//     to a trailing "Uncategorized findings" suite rather than being dropped.
//
// Even a run with no controls writes a valid (empty) <testsuites> document,
// so a GitLab artifact upload never fails with "missing report".

const (
	junitRootName      = "Plumber"
	junitUncategorized = "Uncategorized findings"
	junitPassingCase   = "ok"
	junitSkippedCase   = "skipped"
	junitDismissed     = "dismissed on the Plumber platform"
	// junitFingerprintLen is how much of the finding fingerprint goes into
	// the testcase name. GitLab matches base and head test cases by name, so
	// the name needs an identifier that stays the same between runs, and 8
	// hex characters keep it short enough for one widget row.
	junitFingerprintLen = 8
	junitDefaultDocBase = "https://getplumber.io/docs/cli/issues/"
	// junitNameMax caps a finding's message in the testcase name. GitLab
	// renders the name as a single row in the Test summary widget, where a
	// long or multiline message is unreadable; the full text stays in the
	// <failure> body.
	junitNameMax = 80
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

// junitProperties marks a run whose data collection was incomplete. SARIF
// stamps a failed invocation and GLSAST a failed scan for that case; JUnit has
// no standard status field, so the same signal rides as a property. The common
// JUnit schema allows <properties> only inside <testsuite>, so every suite
// carries it rather than the root.
type junitProperties struct {
	Properties []junitProperty `xml:"property"`
}

type junitProperty struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

type junitTestSuite struct {
	Name       string           `xml:"name,attr"`
	Tests      int              `xml:"tests,attr"`
	Failures   int              `xml:"failures,attr"`
	Errors     int              `xml:"errors,attr"`
	Skipped    int              `xml:"skipped,attr"`
	Time       string           `xml:"time,attr"`
	Properties *junitProperties `xml:"properties,omitempty"`
	TestCases  []junitTestCase  `xml:"testcase"`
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
// ignores a testcase whose name it has already seen. Finding names already
// carry a stable identifier (see junitCaseName), so the order-based counter
// here is only a last resort for findings that are identical in every field.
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

// junitCaseName builds a readable testcase name from a finding: the code,
// then only the first line of the message, truncated. GitLab shows the name
// as one row in the Test summary widget, so a multiline or very long message
// would make that row unreadable; the complete text stays in the <failure>
// body.
//
// GitLab compares the base and head pipelines' test cases by name, so the
// name ends with an identifier that does not depend on the order findings
// arrive in: the start of the fingerprint, which is line-independent and is
// the same value SARIF, GLSAST and CSV carry. A finding without one falls
// back to its file:line. Two findings with the same code and message, or
// with messages that differ only past the truncation, so stay apart and keep
// their names between runs. Dismissal is not part of the name: it is the
// case's status (see junitFindingCase), so dismissing a finding does not
// change its identity.
func junitCaseName(f opaengine.Finding) string {
	name := f.Code
	msg := f.Message
	if i := strings.IndexByte(msg, '\n'); i >= 0 {
		msg = msg[:i]
	}
	msg = strings.TrimSpace(msg)
	if runes := []rune(msg); len(runes) > junitNameMax {
		msg = string(runes[:junitNameMax]) + "…"
	}
	if msg != "" {
		name += ": " + msg
	}
	if name == "" {
		name = junitUncategorized
	}
	switch {
	case f.Fingerprint != "":
		fp := f.Fingerprint
		if len(fp) > junitFingerprintLen {
			fp = fp[:junitFingerprintLen]
		}
		name += " [" + fp + "]"
	case f.File != "" && f.Line > 0:
		name += fmt.Sprintf(" (%s:%d)", reportFilePath(f.File), f.Line)
	case f.File != "":
		name += " (" + reportFilePath(f.File) + ")"
	}
	return name
}

// junitFindingCase turns one finding into a testcase: a <failure> for an
// open finding, a <skipped> for one the platform has dismissed, so a
// suppressed finding does not count as a failed test in the widget.
func junitFindingCase(f opaengine.Finding, className string, used map[string]bool) junitTestCase {
	tc := junitTestCase{
		Name:      junitUniqueName(junitCaseName(f), used),
		ClassName: className,
		File:      reportFilePath(f.File),
		Time:      "0",
	}
	if f.Dismissed {
		tc.Skipped = &junitSkipped{Message: junitDismissed, Body: junitDismissed + "\n\n" + junitFailureBody(f)}
		return tc
	}
	tc.Failure = &junitFailure{
		Type:    f.Code,
		Message: f.Message,
		Body:    junitFailureBody(f),
	}
	return tc
}

// junitSuite runs one control's verdict into a suite. StatusFor is computed
// FIRST, exactly as buildCSV does: a control whose own data lane failed is
// not evaluable in either direction, and that must win over the findings
// count. A skipped control reports only its skipped case, as CSV writes only
// its summary row. A not-evaluable control still reports its findings (a
// policy evaluation failure keeps them, #489), with a skipped case beside
// them so a module that never fully ran is never reported as a clean pass.
func junitSuite(e control.ControlEntry, findings []opaengine.Finding, result *control.AnalysisResult, used map[string]bool) junitTestSuite {
	suite := junitTestSuite{
		Name:      e.DisplayName,
		Time:      "0",
		TestCases: make([]junitTestCase, 0, max(1, len(findings)+1)),
	}
	status := control.StatusFor(e, result, len(findings))

	if status == control.StatusFailed || status == control.StatusError {
		for _, f := range findings {
			suite.TestCases = append(suite.TestCases, junitFindingCase(f, e.DisplayName, used))
		}
	}

	switch status {
	case control.StatusSkipped, control.StatusError:
		// Reuse csvStatusReason so CSV and JUnit say the same thing: the
		// skip reason for a skipped control, the degraded/not-evaluable
		// reason (including the DegradedReasons fallback) for an error.
		reason := csvStatusReason(status, e, result)
		suite.TestCases = append(suite.TestCases, junitTestCase{
			Name:      junitUniqueName(e.DisplayName+": "+junitSkippedCase, used),
			ClassName: e.DisplayName,
			Time:      "0",
			Skipped:   &junitSkipped{Message: reason, Body: reason},
		})
	case control.StatusPassed:
		if len(findings) == 0 {
			suite.TestCases = append(suite.TestCases, junitTestCase{
				Name:      junitUniqueName(e.DisplayName+": "+junitPassingCase, used),
				ClassName: e.DisplayName,
				Time:      "0",
			})
		}
	}
	// StatusFailed needs no extra case: its findings are the failures above.
	return suite
}

// buildJUnitDocument turns the run's per-control catalog and flat findings
// into a JUnit document. entries comes from outputControlEntries so platform
// mode describes the applied policies' controls, exactly as CSV and OCSF do.
func buildJUnitDocument(entries []control.ControlEntry, result *control.AnalysisResult) junitTestSuites {
	doc := junitTestSuites{
		Name:   junitRootName,
		Time:   "0",
		Suites: make([]junitTestSuite, 0, len(entries)+1),
	}
	if result == nil {
		return doc
	}
	findingsByControl := control.FindingsByControl(result.Findings)
	usedNames := map[string]bool{}

	inCatalog := make(map[string]bool, len(entries))
	for _, e := range entries {
		inCatalog[e.ControlName] = true
		doc.Suites = append(doc.Suites, junitSuite(e, findingsByControl[e.ControlName], result, usedNames))
	}
	// A finding whose control is not in entries has no suite to go to: its
	// code is not in the registry, belongs to the other provider's catalog,
	// or (platform mode) to a control no applied policy declares. Surface it
	// in a trailing suite rather than dropping it, as SARIF and GLSAST keep
	// it. Walking result.Findings keeps the run's order.
	var uncategorized []opaengine.Finding
	for _, f := range result.Findings {
		name := ""
		if info := control.LookupCode(control.ErrorCode(f.Code)); info != nil {
			name = info.ControlName
		}
		if name == "" || !inCatalog[name] {
			uncategorized = append(uncategorized, f)
		}
	}
	if len(uncategorized) > 0 {
		doc.Suites = append(doc.Suites, junitSuite(
			control.ControlEntry{DisplayName: junitUncategorized, ControlName: ""},
			uncategorized, result, usedNames,
		))
	}

	for i := range doc.Suites {
		s := &doc.Suites[i]
		if result.DataCollectionDegraded {
			s.Properties = &junitProperties{Properties: []junitProperty{{Name: "degraded", Value: "true"}}}
		}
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
