package mise

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/getplumber/plumber/internal/ir"
)

func TestCollectProjects(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		// executables are made executable after the files are written.
		executables []string
		// symlinks maps a repository path to a link target. A target that
		// starts with "OUTSIDE/" points into a directory outside the
		// repository, holding outsideFiles.
		symlinks     map[string]string
		outsideFiles map[string]string
		// budget, when set, replaces maxTaskFiles for the case.
		budget int
		want   []ir.MiseProject
		// wantUnreadable lists the files the *ReadError names; the run
		// stops, so Projects is not checked then.
		wantUnreadable []string
		// exemptPaths is Options.ExemptPaths.
		exemptPaths [][]string
	}{
		{
			name: "config tasks with aliases, file tasks named as mise names them, TOML task files",
			files: map[string]string{
				"mise.toml": `[tasks.lint]
alias = "l"
run = "golangci-lint run"

[tasks.build]
alias = ["b", "bld"]
run = "go build"

[tasks]
fmt = "gofmt -w ."
`,
				"mise-tasks/test/_default":    "#!/bin/sh\n#MISE alias=\"t\"\n# [MISE] description=\"tests\"\ngo test ./...\n",
				"mise-tasks/test/integration": "#!/bin/sh\n",
				"mise-tasks/db/migrate.sh":    "#!/bin/sh\n// MISE alias=[\"m\"]\n",
				"mise-tasks/check.zsh":        "#!/bin/zsh\n:: MISE alias=\"c\"\n#MISE alias = [not toml\n",
				"mise-tasks/pack.SH":          "#!/bin/sh\n",
				"mise-tasks/notes.txt":        "#!/bin/sh\n",
				"mise-tasks/readme":           "not executable, not a task\n",
				"mise-tasks/_default":         "#!/bin/sh\n",
				"mise-tasks/.hidden":          "#!/bin/sh\n",
				"mise-tasks/.cache/x":         "#!/bin/sh\n",
				".mise/tasks/scan":            "#!/bin/sh\n",
				".mise/tasks/extra.toml":      "release = \"goreleaser\"\n\n[deploy]\nalias = \"d\"\nrun = \"x\"\n",
			},
			executables: []string{
				"mise-tasks/test/_default", "mise-tasks/test/integration", "mise-tasks/db/migrate.sh",
				"mise-tasks/check.zsh", "mise-tasks/pack.SH", "mise-tasks/notes.txt", "mise-tasks/_default",
				"mise-tasks/.hidden", "mise-tasks/.cache/x", ".mise/tasks/scan",
			},
			want: []ir.MiseProject{{
				Dir: "", Path: "mise.toml",
				Tasks: []ir.MiseTask{
					{Name: "build", Aliases: []string{"b", "bld"}, Source: "mise.toml"},
					{Name: "check", Aliases: []string{"c"}, Source: "mise-tasks/check.zsh"},
					{Name: "db:migrate", Aliases: []string{"m"}, Source: "mise-tasks/db/migrate.sh"},
					{Name: "deploy", Aliases: []string{"d"}, Source: ".mise/tasks/extra.toml"},
					{Name: "fmt", Source: "mise.toml"},
					{Name: "lint", Aliases: []string{"l"}, Source: "mise.toml"},
					{Name: "notes.txt", Source: "mise-tasks/notes.txt"},
					{Name: "pack", Source: "mise-tasks/pack.SH"},
					{Name: "release", Source: ".mise/tasks/extra.toml"},
					{Name: "scan", Source: ".mise/tasks/scan"},
					{Name: "test", Aliases: []string{"t"}, Source: "mise-tasks/test/_default"},
					{Name: "test:integration", Source: "mise-tasks/test/integration"},
				},
			}},
		},
		{
			name: "subprojects inherit their parents' tasks, task dirs and unread includes, not their siblings'",
			files: map[string]string{
				"mise.toml":               "[tasks.lint]\nrun = \"x\"\n\n[task_config]\nincludes = [\"mise-tasks\", \"git::https://github.com/org/shared.git//tasks?ref=v1\"]\n",
				"mise-tasks/fmt":          "#!/bin/sh\n",
				"svc/api/mise.toml":       "[tasks.test]\nrun = \"x\"\n",
				"svc/api/mise-tasks/x":    "#!/bin/sh\n",
				"svc/api/mise.local.toml": "[tasks.mine]\nrun = \"x\"\n",
				"svc/web/mise.toml":       "[tools]\nnode = \"24\"\n",
			},
			executables: []string{"mise-tasks/fmt", "svc/api/mise-tasks/x"},
			want: []ir.MiseProject{
				{Dir: "", Path: "mise.toml",
					Tasks: []ir.MiseTask{
						{Name: "fmt", Source: "mise-tasks/fmt"},
						{Name: "lint", Source: "mise.toml"},
					},
					UnreadIncludes: []string{"git::https://github.com/org/shared.git//tasks?ref=v1"},
				},
				{Dir: "svc/api", Path: "svc/api/mise.toml",
					Tasks: []ir.MiseTask{
						{Name: "fmt", Source: "mise-tasks/fmt"},
						{Name: "lint", Source: "mise.toml"},
						{Name: "mine", Source: "svc/api/mise.local.toml"},
						{Name: "test", Source: "svc/api/mise.toml"},
						{Name: "x", Source: "svc/api/mise-tasks/x"},
					},
					UnreadIncludes: []string{"git::https://github.com/org/shared.git//tasks?ref=v1"},
				},
				{Dir: "svc/web", Path: "svc/web/mise.toml",
					Tasks: []ir.MiseTask{
						{Name: "fmt", Source: "mise-tasks/fmt"},
						{Name: "lint", Source: "mise.toml"},
					},
					UnreadIncludes: []string{"git::https://github.com/org/shared.git//tasks?ref=v1"},
				},
			},
		},
		{
			name: "task_config.includes: files, globs, ** and config_root are read; remote, templated, outside and bad globs are not",
			files: map[string]string{
				"mise.toml": `[task_config]
includes = [
  "tasks.toml",
  "ci/*.toml",
  "deep/**/*.toml",
  "scripts",
  "{{config_root}}/tpl",
  "{{ config_root }}/missing",
  "git::https://github.com/org/shared.git//tasks?ref=v1",
  "oci::ghcr.io/org/tasks:v1",
  "zip::https://example.com/tasks.zip",
  "{{ env.HOME }}/more",
  "/abs/tasks",
  "~/tasks",
  "../outside",
  "ci/[.toml",
  "missing-dir",
]
`,
				"tasks.toml":         "lint = \"x\"\n",
				"ci/a.toml":          "test = \"x\"\n",
				"ci/sub/c.toml":      "notmatched = \"x\"\n",
				"deep/a/b/d.toml":    "scan = \"x\"\n",
				"scripts/build":      "#!/bin/sh\n",
				"tpl/gen":            "#!/bin/sh\n",
				"mise-tasks/ignored": "#!/bin/sh\n",
			},
			executables: []string{"scripts/build", "tpl/gen", "mise-tasks/ignored"},
			want: []ir.MiseProject{{
				Dir: "", Path: "mise.toml",
				Tasks: []ir.MiseTask{
					{Name: "build", Source: "scripts/build"},
					{Name: "gen", Source: "tpl/gen"},
					{Name: "lint", Source: "tasks.toml"},
					{Name: "scan", Source: "deep/a/b/d.toml"},
					{Name: "test", Source: "ci/a.toml"},
				},
				UnreadIncludes: []string{
					"git::https://github.com/org/shared.git//tasks?ref=v1",
					"oci::ghcr.io/org/tasks:v1",
					"zip::https://example.com/tasks.zip",
					"{{ env.HOME }}/more",
					"/abs/tasks",
					"~/tasks",
					"../outside",
					"ci/[.toml",
				},
			}},
		},
		{
			name: "an empty includes list drops the default task dirs, and a repeated include is read once",
			files: map[string]string{
				"mise.toml":     "[task_config]\nincludes = []\n",
				"mise-tasks/x":  "#!/bin/sh\n",
				"svc/mise.toml": "[task_config]\nincludes = [\"t\", \"t\", \"./t\", \"git::x\", \"git::x\"]\n",
				"svc/t/build":   "#!/bin/sh\n",
			},
			executables: []string{"mise-tasks/x", "svc/t/build"},
			want: []ir.MiseProject{
				{Dir: "", Path: "mise.toml"},
				{Dir: "svc", Path: "svc/mise.toml", Tasks: []ir.MiseTask{{Name: "build", Source: "svc/t/build"}}, UnreadIncludes: []string{"git::x"}},
			},
		},
		{
			name: "an include under a file declares nothing, on a checkout as remotely",
			files: map[string]string{
				"mise.toml":  "[task_config]\nincludes = [\"tasks.toml/x\"]\n",
				"tasks.toml": "[lint]\nrun = \"x\"\n",
			},
			want: []ir.MiseProject{{Dir: "", Path: "mise.toml"}},
		},
		{
			name: "symlinks are followed inside the repository only",
			files: map[string]string{
				"mise.toml":       "[task_config]\nincludes = [\"mise-tasks\", \"esc/tasks\"]\n",
				"scripts/lint":    "#!/bin/sh\n",
				"scripts/ci/test": "#!/bin/sh\n",
				"svc/mise.toml":   "[tools]\nnode = \"24\"\n",
			},
			executables:  []string{"scripts/lint", "scripts/ci/test"},
			outsideFiles: map[string]string{"bin/true": "#!/bin/sh\n", "tasks/secret": "#!/bin/sh\n", "dotmise/tasks/leak": "#!/bin/sh\n"},
			symlinks: map[string]string{
				"mise-tasks/lint": "../scripts/lint",
				"mise-tasks/ci":   "../scripts/ci",
				"mise-tasks/out":  "OUTSIDE/bin/true",
				"esc":             "OUTSIDE",
			},
			want: []ir.MiseProject{
				{Dir: "", Path: "mise.toml",
					Tasks: []ir.MiseTask{
						{Name: "ci:test", Source: "mise-tasks/ci/test"},
						{Name: "lint", Source: "mise-tasks/lint"},
					},
					UnreadIncludes: []string{"esc/tasks"},
				},
				{Dir: "svc", Path: "svc/mise.toml",
					Tasks: []ir.MiseTask{
						{Name: "ci:test", Source: "mise-tasks/ci/test"},
						{Name: "lint", Source: "mise-tasks/lint"},
					},
					UnreadIncludes: []string{"esc/tasks"},
				},
			},
		},
		{
			name: "env configs do not count, and task.disable_paths and task.skip drop tasks",
			files: map[string]string{
				"mise.ci.toml":     "[tasks.cionly]\nrun = \"x\"\n\n[task_config]\nincludes = [\"ci-tasks\"]\n",
				"mise.toml":        "[settings]\ntask.disable_paths = [\"mise-tasks/off\"]\ntask.skip = [\"fmt\"]\n\n[tasks]\nfmt = \"x\"\nlint = \"x\"\n",
				"mise-tasks/on":    "#!/bin/sh\n",
				"mise-tasks/off/x": "#!/bin/sh\n",
				"ci-tasks/y":       "#!/bin/sh\n",
			},
			executables: []string{"mise-tasks/on", "mise-tasks/off/x", "ci-tasks/y"},
			want: []ir.MiseProject{{
				Dir: "", Path: "mise.toml",
				Tasks: []ir.MiseTask{
					{Name: "lint", Source: "mise.toml"},
					{Name: "on", Source: "mise-tasks/on"},
				},
			}},
		},
		{
			name: "a parent's task.skip and task.disable_paths apply in a subproject, a subproject's do not reach the parent",
			files: map[string]string{
				"mise.toml":        "[settings]\ntask.disable_paths = [\"mise-tasks/off\"]\ntask.skip = [\"fmt\"]\n\n[tasks]\nfmt = \"x\"\nlint = \"x\"\n",
				"mise-tasks/on":    "#!/bin/sh\n",
				"mise-tasks/off/x": "#!/bin/sh\n",
				"svc/mise.toml":    "[settings]\ntask.skip = [\"lint\"]\n\n[tasks]\nfmt = \"x\"\ntest = \"x\"\n",
			},
			executables: []string{"mise-tasks/on", "mise-tasks/off/x"},
			want: []ir.MiseProject{
				{Dir: "", Path: "mise.toml",
					Tasks: []ir.MiseTask{
						{Name: "lint", Source: "mise.toml"},
						{Name: "on", Source: "mise-tasks/on"},
					},
				},
				{Dir: "svc", Path: "svc/mise.toml",
					Tasks: []ir.MiseTask{
						{Name: "on", Source: "mise-tasks/on"},
						{Name: "test", Source: "svc/mise.toml"},
					},
				},
			},
		},
		{
			name: "past the file cap, the include counts as unread",
			files: map[string]string{
				"mise.toml": "[task_config]\nincludes = [\"many\"]\n",
				"many/a":    "#!/bin/sh\n",
				"many/b":    "#!/bin/sh\n",
				"many/c":    "#!/bin/sh\n",
			},
			executables: []string{"many/a", "many/b", "many/c"},
			budget:      2,
			want: []ir.MiseProject{{
				Dir: "", Path: "mise.toml",
				Tasks:          []ir.MiseTask{{Name: "a", Source: "many/a"}, {Name: "b", Source: "many/b"}},
				UnreadIncludes: []string{"many"},
			}},
		},
		{
			name: "a TOML task file that does not parse is an unreadable task file",
			files: map[string]string{
				"mise.toml":              "[tools]\nnode = \"24\"\n",
				"mise-tasks/broken.toml": "not = [valid\n",
			},
			want:           []ir.MiseProject{{Dir: "", Path: "mise.toml"}},
			wantUnreadable: []string{"mise-tasks/broken.toml"},
		},
		{
			// mise reads svc/.mise/tasks through the link, so Plumber
			// cannot tell what it declares: the run stops.
			name:           "a .mise directory linked outside the repository stops the run",
			files:          map[string]string{"svc/mise.toml": "[tools]\nnode = \"24\"\n"},
			outsideFiles:   map[string]string{"dotmise/tasks/leak": "#!/bin/sh\n"},
			symlinks:       map[string]string{"svc/.mise": "OUTSIDE/dotmise"},
			wantUnreadable: []string{"svc/.mise"},
		},
		{
			// The unreadable config is exempt, or it would stop the run.
			name: "a project under an unreadable config is left out, a sibling with a longer name is not",
			files: map[string]string{
				"svc/mise.toml":     "not = [valid\n",
				"svc/sub/mise.toml": "[tasks.lint]\nrun = \"x\"\n",
				"svc2/mise.toml":    "[tasks.lint]\nrun = \"x\"\n",
			},
			exemptPaths: [][]string{{"svc/mise.toml"}},
			want: []ir.MiseProject{
				{Dir: "svc2", Path: "svc2/mise.toml", Tasks: []ir.MiseTask{{Name: "lint", Source: "svc2/mise.toml"}}},
			},
		},
		{
			name: "a local config names the project only when no shared config does",
			files: map[string]string{
				"mise.local.toml": "[tasks.mine]\nrun = \"x\"\n",
				"svc/mise.toml":   "[tasks.lint]\nrun = \"x\"\n",
			},
			want: []ir.MiseProject{
				{Dir: "", Path: "mise.local.toml", Tasks: []ir.MiseTask{{Name: "mine", Source: "mise.local.toml"}}},
				{Dir: "svc", Path: "svc/mise.toml", Tasks: []ir.MiseTask{
					{Name: "lint", Source: "svc/mise.toml"},
					{Name: "mine", Source: "mise.local.toml"},
				}},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := writeRepo(t, tc.files)
			for _, rel := range tc.executables {
				if err := os.Chmod(filepath.Join(root, filepath.FromSlash(rel)), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			outside := writeRepo(t, tc.outsideFiles)
			for rel := range tc.outsideFiles {
				if err := os.Chmod(filepath.Join(outside, filepath.FromSlash(rel)), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for rel, target := range tc.symlinks {
				if rest, ok := strings.CutPrefix(target, "OUTSIDE"); ok {
					target = outside + filepath.FromSlash(rest)
				}
				p := filepath.Join(root, filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, p); err != nil {
					t.Fatal(err)
				}
			}
			if tc.budget > 0 {
				saved := maxTaskFiles
				maxTaskFiles = tc.budget
				t.Cleanup(func() { maxTaskFiles = saved })
			}
			got, err := scanBoth(t, root, Options{Tasks: true, Lockfiles: true, ExemptPaths: tc.exemptPaths}, true)
			var gotUnreadable []string
			if re, ok := errors.AsType[*ReadError](err); ok {
				for _, f := range re.Files {
					gotUnreadable = append(gotUnreadable, f.Path)
				}
			} else if err != nil {
				t.Fatalf("Scan error = %v, want a *ReadError or nil", err)
			}
			if !reflect.DeepEqual(gotUnreadable, tc.wantUnreadable) {
				t.Errorf("unreadable files = %v, want %v", gotUnreadable, tc.wantUnreadable)
			}
			if err != nil {
				return
			}
			if !reflect.DeepEqual(got.Projects, tc.want) {
				t.Errorf("Projects =\n%#v\nwant\n%#v", got.Projects, tc.want)
			}
		})
	}
}
