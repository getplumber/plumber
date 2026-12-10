package gitlab

import (
	"io"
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
