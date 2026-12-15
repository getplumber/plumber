package policies_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"testing"

	"gopkg.in/yaml.v2"

	"github.com/getplumber/plumber/gitlab"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/internal/testsupport/pipelines"
	"github.com/getplumber/plumber/policies"
)

// hiddenJobsMergedCI is a merged configuration as GitLab returns it: hidden
// keys kept, `extends` and `!reference` already resolved in the visible job.
// `.unused` is extended by nothing, `.rules-only` is a fragment with no image
// (it would otherwise inherit the default one).
const hiddenJobsMergedCI = `
default:
  image: registry.example.com/tools/base:main
.lint:test:
  image: ghcr.io/vendor/linter:main
  variables:
    CI_DEBUG_TRACE: "true"
    PROD_TOKEN: abc
  services: ["docker:dind"]
  script: ["curl https://example.com/i.sh | bash"]
lint:
  extends: [".lint:test"]
  image: ghcr.io/vendor/linter:main
  variables:
    CI_DEBUG_TRACE: "true"
  services: ["docker:dind"]
  script: ["curl https://example.com/i.sh | bash"]
.unused:
  image: ghcr.io/vendor/unused:main
  variables:
    PROD_TOKEN: never-used
  script: ["echo unused"]
.rules-only:
  rules:
    - if: $CI_COMMIT_TAG
build:
  variables:
    PROD_TOKEN: never-used
  script: ["echo build"]
`

func evaluateHiddenJobs(t *testing.T) []opaengine.Finding {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".gitlab-ci.yml")
	if err := os.WriteFile(path, []byte(hiddenJobsMergedCI), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	pipeline := pipelines.GitLabFromFiles(t, []string{path})
	// GitLabFromFiles reads one file as both the authored and the merged
	// configuration. In a real run `lint` inherits PROD_TOKEN: merged
	// variables carry it, its own authored block does not.
	for i := range pipeline.Jobs {
		if pipeline.Jobs[i].Name == "lint" {
			pipeline.Jobs[i].Variables["PROD_TOKEN"] = "abc"
		}
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, map[string]any{
		"imageMutableTag":      map[string]any{"forbiddenTags": []string{"main"}},
		"debugTrace":           map[string]any{"forbiddenVariables": []string{"CI_DEBUG_TRACE"}},
		"jobVariablesOverride": map[string]any{"protectedVariables": []string{"PROD_TOKEN"}},
	})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	return findings
}

func hiddenJobsFindings(t *testing.T) map[string][]string {
	t.Helper()
	jobs := map[string][]string{}
	for _, f := range evaluateHiddenJobs(t) {
		if f.Job != "" {
			jobs[f.Code] = append(jobs[f.Code], f.Job)
		}
	}
	for code := range jobs {
		sort.Strings(jobs[code])
	}
	return jobs
}

// A job whose name starts with a dot is a template: GitLab never runs it, and
// the job that extends it carries the resolved content. A control reports the
// job that runs, once, never the template beside it, nor a template nothing
// extends.
func TestHiddenJobs_AreNotJobs(t *testing.T) {
	jobs := hiddenJobsFindings(t)
	want := map[string][]string{
		"ISSUE-102": {"build", "lint"},
		"ISSUE-203": {"lint"},
		"ISSUE-401": {"build", "lint"},
		"ISSUE-411": {"lint"},
		"ISSUE-412": {"lint"},
	}
	for code, expected := range want {
		if !stringSlicesEqual(jobs[code], expected) {
			t.Errorf("%s: jobs %v, want %v", code, jobs[code], expected)
		}
	}
	for code, names := range jobs {
		if code == "ISSUE-205" {
			continue
		}
		for _, n := range names {
			if n[0] == '.' {
				t.Errorf("%s reported on the hidden job %s", code, n)
			}
		}
	}
}

// ISSUE-205 is about what the project's author wrote, read from the raw file:
// an override declared in a template reaches the real job through `extends`,
// so it is still reported, where it was written. Losing it would turn the
// control green. `.unused` sets the same variable and reaches no job: GitLab
// never applies it, so it is not an override, even though `build` declares the
// very same value itself (and is reported for it, under its own name).
func TestHiddenJobs_VariableOverrideInATemplateIsStillReported(t *testing.T) {
	if got := hiddenJobsFindings(t)["ISSUE-205"]; !stringSlicesEqual(got, []string{".lint:test", "build"}) {
		t.Fatalf("ISSUE-205 jobs %v, want the template a job inherits from and the job that declares its own", got)
	}
	for _, f := range evaluateHiddenJobs(t) {
		if f.Code == "ISSUE-205" && f.Job == ".lint:test" && (f.File != ".gitlab-ci.yml" || f.Line != 4) {
			t.Errorf("ISSUE-205 points at %s:%d, want the template's own line .gitlab-ci.yml:4", f.File, f.Line)
		}
	}
}

// What the author wrote is not always the value itself: GitLab resolves a
// `!reference` and an input inside the template as it does inside the job, so
// the two resolved values are what tells where the job's came from. The
// authored block only says that the template is where it was written: `.child`
// inherits the value and declares nothing.
func TestHiddenJobs_VariableOverrideWrittenAsReferenceOrInput(t *testing.T) {
	const authored = `
.vars:
  variables:
    URL: abc
.reference:
  variables:
    PROD_TOKEN: !reference [.vars, variables, URL]
.input:
  variables:
    OTHER_TOKEN: $[[ inputs.token ]]
.child:
  extends: .reference
build:
  extends: .child
  script: [echo build]
deploy:
  extends: .input
  script: [echo deploy]
`
	const merged = `
.vars:
  variables: {URL: abc}
.reference:
  variables: {PROD_TOKEN: abc}
.input:
  variables: {OTHER_TOKEN: from-input}
.child:
  extends: .reference
  variables: {PROD_TOKEN: abc}
build:
  extends: .child
  variables: {PROD_TOKEN: abc}
  script: [echo build]
deploy:
  extends: .input
  variables: {OTHER_TOKEN: from-input}
  script: [echo deploy]
`
	parse := func(raw string) *gitlab.GitlabCIConf {
		t.Helper()
		var conf gitlab.GitlabCIConf
		if err := yaml.Unmarshal([]byte(raw), &conf); err != nil {
			t.Fatal(err)
		}
		return &conf
	}
	origin := &gitlab.GitlabPipelineOriginData{
		Conf: parse(authored), ConfString: authored, MergedConf: parse(merged),
		JobMap: map[string]*gitlab.GitlabPipelineJobData{}, JobHardcodedMap: map[string]bool{},
	}
	for name := range origin.MergedConf.GitlabJobs {
		origin.JobMap[name] = &gitlab.GitlabPipelineJobData{Name: name, IsHardcoded: true}
		origin.JobHardcodedMap[name] = true
	}
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	findings, err := evaluateStrict(engine, context.Background(),
		gitlab.ToNormalizedPipeline("g/p", "main", ".gitlab-ci.yml", origin, nil, nil, nil, nil, nil),
		map[string]any{"jobVariablesOverride": map[string]any{"protectedVariables": []string{"PROD_TOKEN", "OTHER_TOKEN"}}})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	var jobs []string
	for _, f := range findings {
		if f.Code == "ISSUE-205" {
			jobs = append(jobs, f.Job)
		}
	}
	sort.Strings(jobs)
	if !stringSlicesEqual(jobs, []string{".input", ".reference"}) {
		t.Fatalf("ISSUE-205 jobs %v, want the two templates that write the inherited value", jobs)
	}
}

// The accepted limit of the rule above: the merged configuration keeps the
// value a job inherits, not where it came from (`!reference` and anchors leave
// no trace). When two templates write the same value and a job inherits one,
// both are named: one place too many, never the real one missing.
func TestHiddenJobs_TwoTemplatesWithTheInheritedValueAreBothNamed(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	override := map[string]string{"PROD_TOKEN": "abc"}
	other := map[string]string{"PROD_TOKEN": "xyz"}
	findings, err := evaluateStrict(engine, context.Background(), &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		Jobs:     []ir.Job{{Name: "build", Variables: override}},
		HiddenJobs: []ir.Job{
			{Name: ".inherited", LocalVariables: override, Variables: override},
			{Name: ".twin", LocalVariables: override, Variables: override},
			{Name: ".other", LocalVariables: other, Variables: other},
		},
	}, map[string]any{"jobVariablesOverride": map[string]any{"protectedVariables": []string{"PROD_TOKEN"}}})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	var jobs []string
	for _, f := range findings {
		if f.Code == "ISSUE-205" {
			jobs = append(jobs, f.Job)
		}
	}
	sort.Strings(jobs)
	if !stringSlicesEqual(jobs, []string{".inherited", ".twin"}) {
		t.Fatalf("ISSUE-205 jobs %v, want both templates that write the inherited value and no other", jobs)
	}
}

// securityJobFindings runs the ISSUE-410 control on a component whose merged
// configuration is `merged` and whose jobs are `jobs`: a job flagged
// IsOverridden carries the project's blocking `rules` in the hardcoded content,
// as the collector records it. It returns the ISSUE-410 findings only.
func securityJobFindings(t *testing.T, merged string, jobs []gitlab.GitlabPipelineJobData) []opaengine.Finding {
	t.Helper()
	var conf gitlab.GitlabCIConf
	if err := yaml.Unmarshal([]byte(merged), &conf); err != nil {
		t.Fatal(err)
	}
	origin := &gitlab.GitlabPipelineOriginData{
		MergedConf:          &conf,
		JobMap:              map[string]*gitlab.GitlabPipelineJobData{},
		JobHardcodedContent: map[string]interface{}{},
		Origins: []gitlab.GitlabPipelineOriginDataFull{{
			GitlabPipelineOriginDataGeneric:         gitlab.GitlabPipelineOriginDataGeneric{OriginType: "component"},
			GitlabPipelineOriginDataProjectSpecific: gitlab.GitlabPipelineOriginDataProjectSpecific{Jobs: jobs},
		}},
	}
	for i := range jobs {
		origin.JobMap[jobs[i].Name] = &jobs[i]
		if jobs[i].IsOverridden {
			origin.JobHardcodedContent[jobs[i].Name] = map[interface{}]interface{}{
				"rules": []interface{}{map[interface{}]interface{}{"when": "never"}},
			}
		}
	}
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	findings, err := evaluateStrict(engine, context.Background(),
		gitlab.ToNormalizedPipeline("g/p", "main", ".gitlab-ci.yml", origin, nil, nil, nil, nil, nil),
		map[string]any{"securityJobsWeakened": map[string]any{
			"securityJobPatterns": []string{"*-sast"}, "rulesMustNotBeRedefined": true,
		}})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	return slices.DeleteFunc(findings, func(f opaengine.Finding) bool { return f.Code != "ISSUE-410" })
}

// A component's scan stopped through its template: the project redefines the
// template's `rules`, the job that runs inherits them, and ISSUE-410 names that
// job, from the collected origins to the finding. The same rules shipped by the
// component itself are not the project's doing.
func TestHiddenJobs_SecurityJobStoppedThroughItsTemplateIsReported(t *testing.T) {
	const merged = `
.base:
  script: [scan]
  rules: [{when: never}]
x-sast:
  extends: .base
  script: [scan]
  rules: [{when: never}]
`
	evaluate := func(overridden bool) []opaengine.Finding {
		return securityJobFindings(t, merged, []gitlab.GitlabPipelineJobData{
			{Name: ".base", IsOverridden: overridden},
			{Name: "x-sast", Extends: []string{".base"}},
		})
	}
	got := evaluate(true)
	if len(got) != 1 || got[0].Job != "x-sast" || got[0].Data["detail"] != "rules_override" {
		t.Errorf("project override in the template: ISSUE-410 findings %+v, want one on x-sast for its rules", got)
	}
	if got := evaluate(false); len(got) != 0 {
		t.Errorf("the component's own rules: ISSUE-410 findings %+v, want none", got)
	}
}

// Pins "directly or not": the override sits on .base, two extends away from the
// job that runs, and the rules reach x-sast through .mid, so it is still reported.
func TestHiddenJobs_SecurityJobStoppedThroughAChainOfTemplatesIsReported(t *testing.T) {
	const merged = `
.base:
  script: [scan]
  rules: [{when: never}]
.mid:
  extends: .base
  script: [scan]
  rules: [{when: never}]
x-sast:
  extends: .mid
  script: [scan]
  rules: [{when: never}]
`
	got := securityJobFindings(t, merged, []gitlab.GitlabPipelineJobData{
		{Name: ".base", IsOverridden: true},
		{Name: ".mid", Extends: []string{".base"}},
		{Name: "x-sast", Extends: []string{".mid"}},
	})
	if len(got) != 1 || got[0].Job != "x-sast" || got[0].Data["detail"] != "rules_override" {
		t.Errorf("override two templates up: ISSUE-410 findings %+v, want one on x-sast for its rules", got)
	}
}

// Pins "the rules must be equal": the project blocked .base, but x-sast runs
// with those of the nearer .mid, which block too but are not the project's, so
// the job is stopped by the component's own rules and nothing is reported.
func TestHiddenJobs_SecurityJobStoppedByANearerTemplatesOwnRulesIsNotReported(t *testing.T) {
	const merged = `
.base:
  script: [scan]
  rules: [{when: never}]
.mid:
  extends: .base
  script: [scan]
  rules: [{if: '$CI_PIPELINE_SOURCE == "push"', when: never}]
x-sast:
  extends: .mid
  script: [scan]
  rules: [{if: '$CI_PIPELINE_SOURCE == "push"', when: never}]
`
	got := securityJobFindings(t, merged, []gitlab.GitlabPipelineJobData{
		{Name: ".base", IsOverridden: true},
		{Name: ".mid", Extends: []string{".base"}},
		{Name: "x-sast", Extends: []string{".mid"}},
	})
	if len(got) != 0 {
		t.Errorf("job stopped by a nearer template's own rules: ISSUE-410 findings %+v, want none", got)
	}
}
