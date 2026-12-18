package github

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/getplumber/plumber/internal/ir"
)

const lockfileTestWorkflow = `name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5.0.1
`

const lockfileTestContent = `version: v0.0.2
workflows:
    '.github/workflows/ci.yml':
        - 'actions/checkout@v5.0.1'
dependencies:
    'actions/checkout@v5.0.1':
        ref: 'v5.0.1'
        commit: 'sha1-93cb6efe18208431cddfb8368fd83d5badbf9bfd'
        owner_id: 44036562
        repo_id: 197814629
`

// writeLockfileRepo lays out a checkout with one workflow and lets setup
// place (or not) whatever sits at .github/workflows/actions.lock.
func writeLockfileRepo(t *testing.T, setup func(dir string)) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ci.yml"), []byte(lockfileTestWorkflow), 0o644); err != nil {
		t.Fatal(err)
	}
	if setup != nil {
		setup(dir)
	}
	return root
}

// writeLockfile is a setup of writeLockfileRepo that commits text as the
// lockfile.
func writeLockfile(t *testing.T, text string) func(dir string) {
	return func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, "actions.lock"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestScanGitHubWorkflows_WorkflowLockfile(t *testing.T) {
	cases := []struct {
		name        string
		setup       func(dir string)
		want        string
		wantLocked  bool
		wantPartial bool
	}{
		{name: "absent", want: ""},
		{
			name:       "regular file",
			setup:      writeLockfile(t, lockfileTestContent),
			want:       ".github/workflows/actions.lock",
			wantLocked: true,
		},
		{
			name:        "unknown version",
			setup:       writeLockfile(t, "version: v9.0.0\n"),
			want:        ".github/workflows/actions.lock",
			wantPartial: true,
		},
		{
			name: "directory",
			setup: func(dir string) {
				if err := os.Mkdir(filepath.Join(dir, "actions.lock"), 0o755); err != nil {
					t.Fatal(err)
				}
			},
			want: "",
		},
		{
			name: "symlink",
			setup: func(dir string) {
				target := filepath.Join(dir, "real.lock")
				if err := os.WriteFile(target, []byte(lockfileTestContent), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, filepath.Join(dir, "actions.lock")); err != nil {
					t.Skipf("symlink unsupported: %v", err)
				}
			},
			want: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := writeLockfileRepo(t, tc.setup)
			pipeline, partial, err := ScanGitHubWorkflowsWithProgress("owner/repo", "main", root, "", false, false, nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			if pipeline.WorkflowLockfilePath != tc.want {
				t.Errorf("WorkflowLockfilePath = %q, want %q", pipeline.WorkflowLockfilePath, tc.want)
			}
			if len(pipeline.Jobs) != 1 {
				t.Fatalf("jobs = %d, want 1 (the lockfile must not be read as a workflow)", len(pipeline.Jobs))
			}
			if got := pipeline.Jobs[0].Uses[0].LockedByLockfile; got != tc.wantLocked {
				t.Errorf("checkout LockedByLockfile = %v, want %v", got, tc.wantLocked)
			}
			if (len(partial) != 0) != tc.wantPartial {
				t.Errorf("partial errors = %v, want some: %v", partial, tc.wantPartial)
			}
		})
	}
}

func TestScanGitHubWorkflowsRemote_WorkflowLockfile(t *testing.T) {
	cases := []struct {
		name        string
		files       map[string]fakeFile
		want        string
		wantLocked  bool
		wantPartial bool
	}{
		{name: "absent", want: ""},
		{
			name:       "file",
			files:      map[string]fakeFile{".github/workflows/actions.lock": {text: lockfileTestContent}},
			want:       ".github/workflows/actions.lock",
			wantLocked: true,
		},
		{
			name:        "not yaml",
			files:       map[string]fakeFile{".github/workflows/actions.lock": {text: "lock: ["}},
			want:        ".github/workflows/actions.lock",
			wantPartial: true,
		},
		{
			name:  "directory",
			files: map[string]fakeFile{".github/workflows/actions.lock/x": {text: "lock"}},
			want:  "",
		},
		{
			name:  "symlink",
			files: map[string]fakeFile{".github/workflows/actions.lock": {text: "../lock", mode: 0o120000}},
			want:  "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]fakeFile{".github/workflows/ci.yml": {text: lockfileTestWorkflow}}
			for p, f := range tc.files {
				files[p] = f
			}
			queries := swapGitRepo(t, gitRepo{refs: []string{"refs/heads/feature/x"}, files: files})
			restRecorder(t, nil)

			pipeline, partial, err := ScanGitHubWorkflowsRemote("", "owner", "repo", "feature/x", false, false, nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			if (len(partial) != 0) != tc.wantPartial {
				t.Errorf("partial errors = %v, want some: %v", partial, tc.wantPartial)
			}
			if got := (*queries)[0].Variables["t0"]; got != "refs/heads/feature/x:.github/workflows" {
				t.Errorf("tree expression = %v, want the analyzed branch", got)
			}
			if pipeline.WorkflowLockfilePath != tc.want {
				t.Errorf("WorkflowLockfilePath = %q, want %q", pipeline.WorkflowLockfilePath, tc.want)
			}
			if pipeline.WorkflowFileCount != 1 {
				t.Errorf("WorkflowFileCount = %d, want 1", pipeline.WorkflowFileCount)
			}
			if got := pipeline.Jobs[0].Uses[0].LockedByLockfile; got != tc.wantLocked {
				t.Errorf("checkout LockedByLockfile = %v, want %v", got, tc.wantLocked)
			}
		})
	}
}

func TestParseWorkflowLockfile(t *testing.T) {
	cases := []struct {
		name    string
		text    string
		want    *ir.WorkflowLockfile
		wantErr string
	}{
		{
			name: "v0.0.3 with an empty workflow entry",
			text: `version: 'v0.0.3'
workflows:
    '.github/workflows/ci.yml':
        - 'CodSpeedHQ/action@v5.8.1'
    '.github/workflows/caller.yml': []
dependencies:
    'codspeedhq/action@v5.8.1':
        ref: 'v5.8.1'
        commit: 'sha1-0123456789abcdef0123456789abcdef01234567'
    'actions/attest@508db95dd578ae2727ebd6217d5ba78e4fbda05d':
        ref: '508db95dd578ae2727ebd6217d5ba78e4fbda05d'
`,
			want: &ir.WorkflowLockfile{
				Version: "v0.0.3",
				Workflows: map[string][]string{
					".github/workflows/ci.yml":     {"codspeedhq/action@v5.8.1"},
					".github/workflows/caller.yml": {},
				},
				Dependencies: []string{"actions/attest@508db95dd578ae2727ebd6217d5ba78e4fbda05d", "codspeedhq/action@v5.8.1"},
			},
		},
		{name: "unknown version", text: "version: 'v1.0.0'\n", wantErr: `unknown lockfile version "v1.0.0"`},
		{name: "no version", text: "workflows: {}\n", wantErr: `unknown lockfile version ""`},
		{name: "not yaml", text: "workflows: [", wantErr: "yaml"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseWorkflowLockfile(tc.text)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want one containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("lockfile = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestLockfileKey(t *testing.T) {
	cases := map[string]string{
		"CodSpeedHQ/action@v5.8.1":          "codspeedhq/action@v5.8.1",
		"Owner/Repo/Path/To/action@Main":    "owner/repo@Main",
		"github/codeql-action/init@v4.39.5": "github/codeql-action@v4.39.5",
		"actions/checkout":                  "actions/checkout",
		"$/.github/actions/setup":           "$/.github/actions/setup",
	}
	for in, want := range cases {
		if got := lockfileKey(in); got != want {
			t.Errorf("lockfileKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestMarkLockfileCoverage pins the per-workflow rule of
// getplumber-examples/github-actions-miscellaneous-knowledge,
// test/2026-12-18-lockfile-partial-onboarding (#658): only the listed
// workflow ran at the locked commit (run 50273932703); an unlisted one ran
// the live tag, with a dependency entry for the action (run 50273932774)
// or without one (run 50273932729); in a same-repo reusable workflow the
// called file's own listing decided, not its caller's (runs 50274239504
// and 50274239537).
func TestMarkLockfileCoverage(t *testing.T) {
	const checkout = "actions/checkout@v4"
	lock := &ir.WorkflowLockfile{
		Version: "v0.0.3",
		Workflows: map[string][]string{
			".github/workflows/listed.yml":        {checkout, "owner/composite@v1"},
			".github/workflows/callee-listed.yml": {checkout},
			".github/workflows/caller-listed.yml": {},
			".github/workflows/edited.yml":        {checkout},
			".github/workflows/listed-local.yml":  {"$/.github/actions/setup"},
			".github/workflows/codeql.yml":        {"github/codeql-action@v4.39.5"},
		},
		Dependencies: []string{"$/.github/actions/setup", checkout, "github/codeql-action@v4.39.5", "owner/composite@v1", "owner/inner@v2", "owner/unlisted-composite@v1"},
	}
	cases := []struct {
		name string
		job  ir.Job
		want []bool
	}{
		{"listed workflow", ir.Job{OriginFile: "/repo/.github/workflows/listed.yml", Uses: []ir.Action{{Uses: checkout}}}, []bool{true}},
		{"listed workflow, remote path", ir.Job{OriginFile: ".github/workflows/listed.yml", Uses: []ir.Action{{Uses: checkout}}}, []bool{true}},
		{"unlisted workflow, action with an entry", ir.Job{OriginFile: ".github/workflows/unlisted-locked-dep.yml", Uses: []ir.Action{{Uses: checkout}}}, []bool{false}},
		{"unlisted workflow, action without an entry", ir.Job{OriginFile: ".github/workflows/unlisted-other-dep.yml", Uses: []ir.Action{{Uses: "actions/github-script@v7"}}}, []bool{false}},
		{"listed callee behind an unlisted caller", ir.Job{OriginFile: ".github/workflows/callee-listed.yml", Uses: []ir.Action{{Uses: checkout}}}, []bool{true}},
		{"unlisted callee behind a listed caller", ir.Job{OriginFile: ".github/workflows/callee-unlisted.yml", Uses: []ir.Action{{Uses: checkout}}}, []bool{false}},
		{"reference edited after locking", ir.Job{OriginFile: ".github/workflows/edited.yml", Uses: []ir.Action{{Uses: "actions/checkout@v5"}}}, []bool{false}},
		{"owner case differs", ir.Job{OriginFile: ".github/workflows/listed.yml", Uses: []ir.Action{{Uses: "Actions/Checkout@v4"}}}, []bool{true}},
		{"ref case differs", ir.Job{OriginFile: ".github/workflows/listed.yml", Uses: []ir.Action{{Uses: "actions/checkout@V4"}}}, []bool{false}},
		{
			"step of a locked composite action",
			ir.Job{OriginFile: ".github/workflows/listed.yml", Uses: []ir.Action{
				{Uses: "owner/composite@v1"},
				{Uses: "owner/inner@v2", Nested: true, Via: []string{"owner/composite@v1"}},
				{Uses: "owner/unlocked-inner@v3", Nested: true, Via: []string{"owner/composite@v1"}},
			}},
			[]bool{true, true, false},
		},
		{
			"step of a composite action the workflow does not list",
			ir.Job{OriginFile: ".github/workflows/listed.yml", Uses: []ir.Action{
				{Uses: "owner/unlisted-composite@v1"},
				{Uses: "owner/inner@v2", Nested: true, Via: []string{"owner/unlisted-composite@v1"}},
			}},
			[]bool{false, false},
		},
		{
			"step of a local composite action",
			ir.Job{OriginFile: ".github/workflows/listed.yml", Uses: []ir.Action{
				{Uses: "./.github/actions/setup"},
				{Uses: "owner/inner@v2", Nested: true, Via: []string{"./.github/actions/setup"}},
			}},
			[]bool{false, false},
		},
		{
			"subpath actions, keyed by repository",
			ir.Job{OriginFile: ".github/workflows/codeql.yml", Uses: []ir.Action{
				{Uses: "github/codeql-action/init@v4.39.5"},
				{Uses: "github/codeql-action/analyze@v4.39.5"},
			}},
			[]bool{true, true},
		},
		{"same-repo $/ action with an entry", ir.Job{OriginFile: ".github/workflows/listed-local.yml", Uses: []ir.Action{{Uses: "$/.github/actions/setup"}}}, []bool{false}},
		{"job of another repository's reusable workflow", ir.Job{Nested: true, OriginFile: ".github/workflows/listed.yml", Uses: []ir.Action{{Uses: checkout, Nested: true}}}, []bool{false}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pipeline := &ir.NormalizedPipeline{WorkflowLockfile: lock, Jobs: []ir.Job{tc.job}}
			markLockfileCoverage(pipeline)
			var got []bool
			for _, use := range pipeline.Jobs[0].Uses {
				got = append(got, use.LockedByLockfile)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("LockedByLockfile = %v, want %v", got, tc.want)
			}
		})
	}
}
