//go:build cli && corpus

package corpus

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type finding struct {
	code string
	job  string
	file string
	line int
}

type oldIssue struct {
	Code string `json:"code"`
	Job  string `json:"job"`
	URL  string `json:"url"`
}

func readOldFindings(data []byte) ([]finding, error) {
	var report map[string]jsontext.Value
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("parse the old report: %w", err)
	}
	var findings []finding
	for name, raw := range report {
		if !strings.HasSuffix(name, "Result") {
			continue
		}
		var result struct {
			Issues []oldIssue `json:"issues"`
		}
		if err := json.Unmarshal(raw, &result); err != nil {
			return nil, fmt.Errorf("parse %s of the old report: %w", name, err)
		}
		for _, is := range result.Issues {
			if !strings.HasPrefix(is.Code, "ISSUE-") {
				continue
			}
			file, line := blobLocation(is.URL)
			findings = append(findings, finding{code: is.Code, job: is.Job, file: file, line: line})
		}
	}
	return findings, nil
}

func blobLocation(u string) (file string, line int) {
	_, rest, ok := strings.Cut(u, "/-/blob/")
	if !ok {
		return "", 0
	}
	_, path, ok := strings.Cut(rest, "/")
	if !ok {
		return "", 0
	}
	if p, l, ok := strings.CutLast(path, "#L"); ok {
		if n, err := strconv.Atoi(l); err == nil {
			path, line = p, n
		}
	}
	if p, err := url.PathUnescape(path); err == nil {
		path = p
	}
	return path, line
}

func readV1Findings(data []byte) ([]finding, error) {
	var report struct {
		Findings []struct {
			Code string `json:"code"`
			Job  string `json:"job"`
			File string `json:"file"`
			Line int    `json:"line"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("parse the v1 report: %w", err)
	}
	findings := make([]finding, 0, len(report.Findings))
	for _, f := range report.Findings {
		findings = append(findings, finding{code: f.Code, job: f.Job, file: f.File, line: f.Line})
	}
	return findings, nil
}

func ciJobs(data []byte) (map[string]bool, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse the CI file: %w", err)
	}
	jobs := map[string]bool{}
	if len(doc.Content) == 0 {
		return jobs, nil
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, errors.New("the CI file isn't a mapping")
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		jobs[root.Content[i].Value] = true
	}
	return jobs, nil
}

func (f finding) key(own map[string]bool) string {
	switch {
	case f.job == "":
		return f.code
	case own[f.job] && f.file != "":
		return fmt.Sprintf("%s %q %s:%d", f.code, f.job, f.file, f.line)
	default:
		return fmt.Sprintf("%s %q", f.code, f.job)
	}
}

func countFindings(findings []finding, own map[string]bool) map[string]string {
	counts := map[string]int{}
	for _, f := range findings {
		counts[f.key(own)]++
	}
	keys := make(map[string]string, len(counts))
	for k, n := range counts {
		keys[k] = strconv.Itoa(n)
	}
	return keys
}
