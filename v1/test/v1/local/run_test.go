//go:build cli

package local

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type cliCase struct {
	name        string
	args        []string
	inputs      []string
	dir         string
	clone       string
	setup       [][]string
	outputFiles []string
	sortLines   bool
	env         []string
}

func runCases(t *testing.T, tests []cliCase) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("testdata", "golden", t.Name(), "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		row := strings.TrimSuffix(filepath.Base(file), ".yaml")
		if !slices.ContainsFunc(tests, func(tt cliCase) bool { return tt.name == row }) {
			t.Errorf("%s has no row: delete it, or add the row %q", file, row)
		}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			runCase(t, tt)
		})
	}
}

func runCase(t *testing.T, tt cliCase) {
	t.Helper()
	path := filepath.Join("testdata", "golden", t.Name()+".yaml")
	if *update {
		if err := run(t, tt).write(path); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := readGolden(path)
	if err != nil {
		t.Fatal(err)
	}
	got := run(t, tt)
	if diff := want.cmp(got); diff != "" {
		t.Errorf("%s: output differs from %s:\n%s", got.Command, path, diff)
	}
}

func run(t *testing.T, tt cliCase) *golden {
	t.Helper()
	sb := newSandbox(t, tt)

	for _, args := range tt.setup {
		if _, stderr, code := sb.runPlumber(t.Context(), args); code != 0 {
			t.Fatalf("setup `%s` exited %d\nstderr:\n%s", plumberCall(args), code, stderr)
		}
	}

	stdout, stderr, code := sb.runPlumber(t.Context(), tt.args)

	got, err := sb.newGolden(tt, stdout, stderr, code)
	if err != nil {
		t.Fatal(err)
	}
	if tt.sortLines {
		got.Stdout, got.Stderr = sortLines(got.Stdout), sortLines(got.Stderr)
	}
	return got
}

func plumberCall(args []string) string {
	return "plumber " + strings.Join(args, " ")
}

func sortLines(s string) string {
	lines := strings.Split(s, "\n")
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}
