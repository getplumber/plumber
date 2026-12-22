//go:build cli && corpus

package corpus

import (
	"bytes"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type expected struct {
	Differences []accepted `yaml:"differences"`
}

type accepted struct {
	Key    string `yaml:"key"`
	Reason string `yaml:"reason"`
}

const maxShown = 20

func readExpected(path string) (*expected, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the expected differences: %w", err)
	}
	var e expected
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&e); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	var keys map[string]any
	if err := yaml.Unmarshal(data, &keys); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if _, ok := keys["differences"]; !ok {
		return nil, fmt.Errorf("%s: missing key %q", path, "differences")
	}
	seen := map[string]bool{}
	for _, a := range e.Differences {
		switch {
		case a.Key == "":
			return nil, fmt.Errorf("%s: a difference has no key", path)
		case strings.TrimSpace(a.Reason) == "":
			return nil, fmt.Errorf("%s: %s has no reason", path, a.Key)
		case seen[a.Key]:
			return nil, fmt.Errorf("%s: %s is listed twice", path, a.Key)
		}
		seen[a.Key] = true
	}
	return &e, nil
}

func (e *expected) check(diffs []difference, p pair) string {
	listed := map[string]bool{}
	for _, a := range e.Differences {
		listed[a.Key] = true
	}
	var unexpected []string
	for _, d := range diffs {
		if listed[d.key] {
			delete(listed, d.key)
			continue
		}
		unexpected = append(unexpected, d.format(p))
	}
	var msgs []string
	if n := len(unexpected); n > 0 {
		msgs = append(msgs, fmt.Sprintf("%d differences not listed:", n))
		msgs = append(msgs, unexpected[:min(n, maxShown)]...)
		if n > maxShown {
			msgs = append(msgs, fmt.Sprintf("… and %d more", n-maxShown))
		}
	}
	for _, a := range e.Differences {
		if listed[a.Key] {
			msgs = append(msgs, "listed but no longer different: "+a.Key)
		}
	}
	return strings.Join(msgs, "\n")
}
