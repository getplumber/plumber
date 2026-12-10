package gitlab

import (
	"io"
	"slices"
	"sort"
	"testing"

	"github.com/sirupsen/logrus"
)

// The bill of materials and every image control read JobImages: a hidden job
// is never pulled under its own name, and a fragment with no image must not
// be given the default one.
func TestJobImages_SkipsHiddenJobs(t *testing.T) {
	quiet := logrus.New()
	quiet.SetOutput(io.Discard)
	conf := &GitlabCIConf{GitlabJobs: map[string]interface{}{
		".base":     map[interface{}]interface{}{"image": "registry.example.com/base:main"},
		".fragment": map[interface{}]interface{}{"rules": []interface{}{map[interface{}]interface{}{"when": "always"}}},
		"lint":      map[interface{}]interface{}{"image": "registry.example.com/base:main", "script": []interface{}{"lint"}},
		"build":     map[interface{}]interface{}{"script": []interface{}{"build"}},
	}}
	images, err := JobImages(logrus.NewEntry(quiet), conf, "registry.example.com/default:1", nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, img := range images {
		got = append(got, img.Job+" "+img.Link)
	}
	sort.Strings(got)
	want := []string{"build registry.example.com/default:1", "lint registry.example.com/base:main"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("images %v, want %v", got, want)
	}
}

// Neither job total counts a template, and an overridden job stays out of the
// hardcoded one.
func TestJobTotals_SkipHiddenJobs(t *testing.T) {
	total, hardcoded := jobTotals(&GitlabPipelineOriginData{
		JobMap:          map[string]*GitlabPipelineJobData{".base": {}, ".unused": {}, "lint": {}, "build": {}, "scan": {}},
		JobHardcodedMap: map[string]bool{".base": true, ".unused": true, "lint": true, "build": true, "scan": false},
	})
	if total != 3 || hardcoded != 2 {
		t.Fatalf("total %d, hardcoded %d, want 3 and 2", total, hardcoded)
	}
}

// A project neutralises a scan by redefining the rules of the component's
// template, not of the job: the job that runs inherits them, so it is the one
// marked. A sibling with its own rules, a job that only looks the same, and a
// template overridden on another key stay unmarked.
func TestToNormalizedPipeline_JobInheritingOverriddenRulesIsMarked(t *testing.T) {
	never := []interface{}{map[interface{}]interface{}{"when": "never"}}
	always := []interface{}{map[interface{}]interface{}{"when": "always"}}
	job := func(rules []interface{}) map[interface{}]interface{} {
		return map[interface{}]interface{}{"script": []interface{}{"scan"}, "rules": rules}
	}
	component := []GitlabPipelineJobData{
		{Name: ".base", IsOverridden: true},
		{Name: ".middle", Extends: []string{".base"}},
		{Name: "x-sast", Extends: []string{".middle"}},
		{Name: "own-rules-sast", Extends: []string{".base"}},
		{Name: "vanilla-sast"},
		{Name: ".image-only", IsOverridden: true},
		{Name: "image-sast", Extends: []string{".image-only"}},
		{Name: ".loop", Extends: []string{"loop-sast"}},
		{Name: "loop-sast", Extends: []string{".loop"}},
	}
	origin := &GitlabPipelineOriginData{
		JobMap: map[string]*GitlabPipelineJobData{},
		JobHardcodedContent: map[string]interface{}{
			".base":       map[interface{}]interface{}{"rules": never},
			".image-only": map[interface{}]interface{}{"image": "alpine"},
		},
		MergedConf: &GitlabCIConf{GitlabJobs: map[string]interface{}{
			".base": job(never), ".middle": job(never), "x-sast": job(never),
			"own-rules-sast": job(always), "vanilla-sast": job(never),
			".image-only": job(never), "image-sast": job(never),
			".loop": job(never), "loop-sast": job(never),
		}},
		Origins: []GitlabPipelineOriginDataFull{{
			GitlabPipelineOriginDataProjectSpecific: GitlabPipelineOriginDataProjectSpecific{Jobs: component},
		}},
	}
	for i := range component {
		origin.JobMap[component[i].Name] = &component[i]
	}
	var marked []string
	for _, j := range ToNormalizedPipeline("g/p", "main", ".gitlab-ci.yml", origin, nil, nil, nil, nil, nil).Jobs {
		if j.Overridden && slices.Contains(j.OverriddenKeys, "rules") {
			marked = append(marked, j.Name)
		}
	}
	if !slices.Equal(marked, []string{"x-sast"}) {
		t.Errorf("jobs marked as inheriting overridden rules: %v, want x-sast alone", marked)
	}
}
