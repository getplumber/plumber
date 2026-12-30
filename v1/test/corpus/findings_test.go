//go:build cli && corpus

package corpus

import (
	"cmp"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/catalog/builtin"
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

type placeFunc func(tt corpusCase, job, page string) (id, file string)

func readOldFindings(tt corpusCase, data []byte, codes map[string]string, place placeFunc) ([]finding, error) {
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
			page, line := splitURL(is.URL)
			f := finding{code: cmp.Or(codes[is.Code], is.Code)}
			f.job, f.file = place(tt, is.Job, page)
			if f.file != "" {
				f.line = line
			}
			findings = append(findings, f)
		}
	}
	return findings, nil
}

func newCodes(provider string) map[string]string {
	codes := map[string]string{}
	for _, c := range builtin.New("").Controls {
		if c.Analyzer != provider {
			continue
		}
		for _, issue := range c.Issues {
			codes[issue.OldCode] = issue.Code
		}
	}
	return codes
}

func splitURL(raw string) (page string, line int) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", 0
	}
	if l, ok := strings.CutPrefix(u.Fragment, "L"); ok {
		if n, err := strconv.Atoi(l); err == nil {
			line = n
		}
	}
	return u.Scheme + "://" + u.Host + u.Path, line
}

func gitlabPlace(_ corpusCase, job, page string) (id, file string) {
	_, blob, _ := strings.Cut(page, "/-/blob/")
	_, file, _ = strings.Cut(blob, "/")
	return job, file
}

func githubPlace(tt corpusCase, job, page string) (id, file string) {
	if _, last, ok := strings.CutLast(job, "/"); ok {
		job = last
	}
	if own, ok := strings.CutPrefix(page, tt.repo+"/blob/"+tt.tag+"/"); ok {
		return job, own
	}
	if strings.Contains(page, "/blob/") {
		return job, page
	}
	return job, ""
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
	var doc map[string]yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse the CI file: %w", err)
	}
	jobs := make(map[string]bool, len(doc))
	for name := range doc {
		jobs[name] = true
	}
	return jobs, nil
}

func (f finding) key() string {
	key := f.code
	if f.job != "" {
		key += fmt.Sprintf(" %q", f.job)
	}
	if f.file != "" {
		key += fmt.Sprintf(" %s:%d", f.file, f.line)
	}
	return key
}

func groupIncludes(findings []finding, own map[string]bool) []finding {
	grouped := make([]finding, 0, len(findings))
	for _, f := range findings {
		if !own[f.job] {
			f.file, f.line = "", 0
		}
		grouped = append(grouped, f)
	}
	return grouped
}

const githubWorkflows = ".github/workflows/"

func groupImports(findings []finding) []finding {
	var grouped []finding
	seen := map[finding]bool{}
	for _, f := range findings {
		if f.file == "" || strings.HasPrefix(f.file, githubWorkflows) {
			grouped = append(grouped, f)
			continue
		}
		f.job = ""
		if !seen[f] {
			seen[f] = true
			grouped = append(grouped, f)
		}
	}
	return grouped
}

func countFindings(findings []finding) map[string]int {
	counts := map[string]int{}
	for _, f := range findings {
		counts[f.key()]++
	}
	return counts
}
