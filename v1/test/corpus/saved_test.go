//go:build cli && corpus

package corpus

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

var update = flag.Bool("update", false, "write the saved findings of each v1 row instead of comparing them")

func runV1Corpus(t *testing.T, provider string, tt corpusCase) {
	t.Helper()
	settings, err := filepath.Abs(filepath.Join("testdata", "v1.plumber.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	checkPin(t, tt)
	v1 := pairs[provider].candidate.with("--config", settings)
	got, _ := analyze(t, provider, v1, tt, ownFindings)
	path := filepath.Join("testdata", "findings", provider, tt.name+".yaml")
	if *update {
		if err = writeSaved(path, got); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := readSaved(path)
	if err != nil {
		t.Fatal(err)
	}
	if msg := (&expected{}).check(diffKeys(want, got), pair{reference: cli{name: "saved"}, candidate: v1}); msg != "" {
		t.Errorf("the v1 report of %s doesn't match %s:\n%s", tt.repo, path, msg)
	}
}

func ownFindings(findings []finding) []finding {
	return slices.DeleteFunc(slices.Clone(findings), func(f finding) bool {
		return strings.Contains(f.file, "://")
	})
}

func readSaved(path string) (map[string]int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the saved findings, which -update writes: %w", err)
	}
	var keys map[string]int
	if err := yaml.Unmarshal(data, &keys); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return keys, nil
}

func writeSaved(path string, keys map[string]int) error {
	data, err := yaml.Marshal(keys)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}
