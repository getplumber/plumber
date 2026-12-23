package cmd

import (
	"testing"

	"github.com/getplumber/plumber/control"
	"github.com/getplumber/plumber/gitlab"
)

// The totals printed under a control count what the control reads: a hidden
// job is a template GitLab never runs, so it adds nothing to them.
func TestStatLines_HiddenJobsAreNotCounted(t *testing.T) {
	job := func() map[string]interface{} {
		return map[string]interface{}{
			"script":    []interface{}{"one", "two"},
			"variables": map[string]interface{}{"A": "1"},
			"services":  []interface{}{"docker:dind"},
		}
	}
	result := &control.AnalysisResult{PipelineImageData: &gitlab.GitlabPipelineImageData{
		MergedConf: &gitlab.GitlabCIConf{GitlabJobs: map[string]interface{}{
			"x-sast": job(), ".x-sast": job(), ".fragment": job(),
		}},
	}, PipelineOriginData: &gitlab.GitlabPipelineOriginData{
		JobMap:          map[string]*gitlab.GitlabPipelineJobData{},
		JobHardcodedMap: map[string]bool{"x-sast": true, ".x-sast": true, ".fragment": true},
	}}
	for name, got := range map[string]int{
		"script lines":      _countScriptLines(result) / 2,
		"variable bindings": _countAllVariableBindings(result),
		"project variables": _countProjectAuthoredVariables(result),
		"dind services":     _countDinDServices(result),
		"security jobs":     _countSecurityJobs(result, nil),
	} {
		if got != 1 {
			t.Errorf("%s counted for %d jobs, want the one job that runs", name, got)
		}
	}
}
