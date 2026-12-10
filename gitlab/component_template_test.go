package gitlab

import (
	"bytes"
	"io"
	"os"
	"testing"

	"gopkg.in/yaml.v3"
)

// componentJobRules returns the `if:` expression of every rule on the component's `plumber` job,
// in order, from the second YAML document of templates/plumber.yml (the first document is the
// component `spec`).
func componentJobRules(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile("../templates/plumber.yml")
	if err != nil {
		t.Fatalf("read the component template: %v", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var spec map[string]any
	if err := dec.Decode(&spec); err != nil {
		t.Fatalf("decode the spec document: %v", err)
	}
	if _, ok := spec["spec"]; !ok {
		t.Fatalf("the first document must be the component spec, got keys %v", keysOf(spec))
	}
	var config map[string]any
	if err := dec.Decode(&config); err != nil {
		t.Fatalf("decode the job document: %v", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		t.Fatalf("the template must hold exactly two documents, third decode err = %v", err)
	}
	job, ok := config["plumber"].(map[string]any)
	if !ok {
		t.Fatalf("the job document must define the `plumber` job, got keys %v", keysOf(config))
	}
	rules, ok := job["rules"].([]any)
	if !ok {
		t.Fatalf("the plumber job must carry a rules list, got %T", job["rules"])
	}
	var ifs []string
	for i, r := range rules {
		m, ok := r.(map[string]any)
		if !ok {
			t.Fatalf("rule %d is not a map: %T", i, r)
		}
		expr, ok := m["if"].(string)
		if !ok {
			t.Fatalf("rule %d has no `if` string: %v", i, m)
		}
		if len(m) != 1 {
			t.Fatalf("rule %d must be a bare `if` (no when/allow_failure override), got %v", i, m)
		}
		ifs = append(ifs, expr)
	}
	return ifs
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// componentTemplateDocs decodes both YAML documents of templates/plumber.yml:
// the component spec and the job definition.
func componentTemplateDocs(t *testing.T) (spec, job map[string]any) {
	t.Helper()
	raw, err := os.ReadFile("../templates/plumber.yml")
	if err != nil {
		t.Fatalf("read the component template: %v", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&spec); err != nil {
		t.Fatalf("decode the spec document: %v", err)
	}
	if err := dec.Decode(&job); err != nil {
		t.Fatalf("decode the job document: %v", err)
	}
	return spec, job
}

// The JUnit report is wired end to end: a spec input feeds the env var the
// CLI reads, the file is uploaded as an artifact, and it is registered as a
// junit report so GitLab renders the MR "Test summary" widget without the
// adopter writing their own job.
func TestComponentTemplate_JUnitInputWiring(t *testing.T) {
	spec, job := componentTemplateDocs(t)

	inputs, ok := spec["spec"].(map[string]any)["inputs"].(map[string]any)
	if !ok {
		t.Fatalf("component spec has no inputs map: %v", spec["spec"])
	}
	if _, ok := inputs["junit_file"]; !ok {
		t.Error("component spec has no junit_file input")
	}

	plumber, ok := job["plumber"].(map[string]any)
	if !ok {
		t.Fatalf("job document has no plumber job: %v", job)
	}
	variables, _ := plumber["variables"].(map[string]any)
	if got := variables["PLUMBER_ANALYZE_JUNIT"]; got != "$[[ inputs.junit_file ]]" {
		t.Errorf("PLUMBER_ANALYZE_JUNIT = %v, want the junit_file input", got)
	}

	artifacts, _ := plumber["artifacts"].(map[string]any)
	paths, _ := artifacts["paths"].([]any)
	foundPath := false
	for _, p := range paths {
		if p == "$[[ inputs.junit_file ]]" {
			foundPath = true
		}
	}
	if !foundPath {
		t.Errorf("junit_file is not in artifacts.paths: %v", paths)
	}
	reports, _ := artifacts["reports"].(map[string]any)
	junit, _ := reports["junit"].([]any)
	if len(junit) != 1 || junit[0] != "$[[ inputs.junit_file ]]" {
		t.Errorf("artifacts.reports.junit = %v, want the junit_file input", junit)
	}
}

// Issue #476: the component job used to run only on MR pipelines, the default branch and tags,
// so a project adopting Plumber through an onboarding MR (branch `plumber/onboard-<id>`) never saw
// the job run on that branch's pipeline. The job now also runs on a branch pipeline whose commit
// has an open merge request, and on any `plumber/` branch. Order and exact expressions are pinned:
// the release pipeline never rewrites this block, so a drift here is a human edit.
func TestComponentTemplate_PlumberJobRules_Issue476(t *testing.T) {
	want := []string{
		`$CI_PIPELINE_SOURCE == "merge_request_event"`,
		`$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH`,
		`$CI_COMMIT_TAG`,
		`$CI_OPEN_MERGE_REQUESTS`,
		`$CI_COMMIT_BRANCH =~ /^plumber\//`,
	}
	got := componentJobRules(t)
	if len(got) != len(want) {
		t.Fatalf("want %d rules, got %d: %q", len(want), len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("rule %d: want %q, got %q", i, want[i], got[i])
		}
	}
}
