package mise

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
)

func including(includes ...string) string {
	return "[task_config]\nincludes = ['" + strings.Join(includes, "', '") + "']\n"
}

func readTasks(d *document.Document) (tasks, unread, files []string) {
	for _, f := range d.Unread {
		files = append(files, f.Path)
	}
	for _, p := range d.Projects {
		for _, include := range p.Includes {
			if include.Unread {
				unread = append(unread, include.Name)
			}
			for _, task := range d.Tasks[include.Glob] {
				text := strings.Join(append([]string{task.Path, task.Name}, task.Alias...), " ")
				if task.Target != task.Path {
					text += " (" + task.Target + ")"
				}
				tasks = append(tasks, text)
			}
		}
	}
	return tasks, unread, files
}

func TestLoadTasks(t *testing.T) {
	t.Parallel()
	const script = "#!/bin/sh\n"
	type want struct {
		tasks  []string
		unread []string
		files  []string
	}
	tests := []struct {
		name    string
		files   map[string]string
		links   map[string]string
		refused []string
		want    want
	}{
		{name: "no config, no task", files: map[string]string{"mise-tasks/x": script}},
		{
			name: "scripts named as mise names them, and task files",
			files: map[string]string{
				"mise.toml":                "",
				"mise-tasks/test/_default": script + "#MISE alias=\"t\"\n", "mise-tasks/test/unit": script, "mise-tasks/db/up.sh": script, "mise-tasks/notes.txt": script,
				"mise-tasks/readme": "not executable", "mise-tasks/_default": script, "mise-tasks/.hidden": script, "mise-tasks/.cache/x": script,
				".mise/tasks/scan": script, ".mise/tasks/extra.toml": "release = \"x\"\n[deploy]\nalias = \"d\"\n", ".mise/tasks/mise.toml": "[tools]\n", ".mise/tasks/mise.local.toml": "",
			},
			want: want{tasks: []string{
				".mise/tasks/extra.toml deploy d", ".mise/tasks/extra.toml release", ".mise/tasks/scan scan",
				"mise-tasks/db/up.sh db:up", "mise-tasks/notes.txt notes.txt", "mise-tasks/test/_default test t", "mise-tasks/test/unit test:unit",
			}},
		},
		{
			name: "files, globs and folders an include names, whatever is missing",
			files: map[string]string{
				"mise.toml":  including("tasks.toml", "ci/*.toml", "deep/**/*.toml", "{{ config_root }}/tpl", "gone", "tasks.toml/x", "script", "pkg/*/.mise/tasks", "."),
				"tasks.toml": "lint = 1", "ci/a.toml": "test = 1", "ci/sub/c.toml": "", "deep/a/b/d.toml": "scan = 1", "deep/e.toml": "deep = 1", "tpl/gen": script, "script": script,
				"pkg/a/.mise/tasks/x": script, "mise-tasks/ignored": "", ".git/hooks/y": script,
			},
			want: want{tasks: []string{
				"ci/a.toml test", "deep/a/b/d.toml scan", "deep/e.toml deep", "deep/e.toml deep", "pkg/a/.mise/tasks/x x", "tasks.toml lint", "tpl/gen gen",
				"ci/a.toml test", "deep/a/b/d.toml scan", "script " + "script", "tasks.toml lint", "tpl/gen tpl:gen",
			}},
		},
		{
			name:  "includes that can't be read",
			files: map[string]string{"mise.toml": including("git::x", "../out", "ci/[.toml", "big")},
			links: map[string]string{"mise-tasks": "../outside"}, refused: []string{"big"},
			want: want{unread: []string{"git::x", "../out", "ci/[.toml", "big"}},
		},
		{
			name:  "two stars at the end match the folder too",
			files: map[string]string{"mise.toml": including("t/**"), "t/lint": script, "t/sub/test": script},
			want:  want{tasks: []string{"t/lint lint", "t/sub/test sub:test", "t/sub/test test"}},
		},
		{
			name:  "links, inside the repository only",
			files: map[string]string{"mise.toml": including("mise-tasks", "esc/tasks", "esc/*"), "scripts/lint": script, "scripts/ci/test": script},
			links: map[string]string{
				"mise-tasks/lint": "../scripts/lint", "mise-tasks/a": "../scripts/ci", "mise-tasks/b": "../scripts/ci", "mise-tasks/up": "../mise-tasks",
				"mise-tasks/out": "../../outside", "mise-tasks/gone": "gone", "esc": "..",
			},
			want: want{
				tasks:  []string{"mise-tasks/a/test a:test (scripts/ci/test)", "mise-tasks/b/test b:test (scripts/ci/test)", "mise-tasks/lint lint (scripts/lint)"},
				unread: []string{"esc/tasks", "esc/*"},
			},
		},
		{
			name:  "too many files: the first ones count",
			files: map[string]string{"mise.toml": including("many", "one.toml"), "many/a": script, "many/b": script, "many/c": script, "many/d": script, "one.toml": "x = 1"},
			want:  want{tasks: []string{"many/a a", "many/b b", "many/c c"}, unread: []string{"many", "one.toml"}},
		},
		{
			name:  "a task file that isn't TOML",
			files: map[string]string{"mise.toml": including("t", "t/broken.toml"), "t/broken.toml": "not = [valid\n", "t/ok": script},
			links: map[string]string{"t/run": "broken.toml"},
			want:  want{tasks: []string{"t/ok ok"}, unread: []string{"t", "t/broken.toml"}, files: []string{"t/broken.toml"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := analyzer.Input{Files: repository(t, tt.files, tt.links), FetchFiles: func(context.Context, []string) ([]string, error) { return tt.refused, nil }}
			d := &document.Document{}
			if content, ok := tt.files["mise.toml"]; ok {
				c, err := model.ParseConfig("mise.toml", []byte(content))
				require.NoError(t, err)
				d.Configs = []*document.Config{{Config: c}}
			}
			limit := maxTaskFiles
			if strings.HasPrefix(tt.name, "too many") {
				limit = 3
			}
			require.NoError(t, loadTasks(t.Context(), in, d, limit))
			tasks, unread, files := readTasks(d)
			assert.Equal(t, tt.want.unread, unread)
			assert.Equal(t, tt.want.files, files)
			assert.ElementsMatch(t, tt.want.tasks, tasks)
		})
	}
}

func TestLoadTasksClosedFolder(t *testing.T) {
	t.Parallel()
	dir := checkout(t, map[string]string{"mise-tasks/a": "#!/bin/sh\n"}, nil)
	require.NoError(t, os.Mkdir(dir+"/mise-tasks/closed", 0o000))
	d := &document.Document{Configs: []*document.Config{{Config: &model.Config{Plumber: model.ConfigFacts{Path: "mise.toml"}}}}}
	require.NoError(t, loadTasks(t.Context(), analyzer.Input{Files: os.DirFS(dir), FetchFiles: fetchNothing}, d, maxTaskFiles))
	assert.Equal(t, document.Include{Name: "mise-tasks", Glob: "mise-tasks", Unread: true}, d.Projects[0].Includes[0])
}

func TestLoadTasksCanceled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	d := &document.Document{Configs: []*document.Config{{Config: &model.Config{Plumber: model.ConfigFacts{Path: "mise.toml"}}}}}
	in := analyzer.Input{Files: repository(t, nil, nil), FetchFiles: fetchNothing}
	assert.ErrorIs(t, loadTasks(ctx, in, d, maxTaskFiles), context.Canceled)
}

func TestLoadTasksResolvesExcludes(t *testing.T) {
	t.Parallel()
	c, err := model.ParseConfig("mise.toml", []byte("settings.task.disable_paths = ['off', 't']\n[task_config]\nexcludes = ['off/*.sh']\n"))
	require.NoError(t, err)
	d := &document.Document{Configs: []*document.Config{{Config: c}}}
	in := analyzer.Input{Files: repository(t, map[string]string{"t/x": ""}, map[string]string{"off": "t"}), FetchFiles: fetchNothing}
	require.NoError(t, loadTasks(t.Context(), in, d, maxTaskFiles))
	assert.Equal(t, []string{"off/*.sh", "t/*.sh"}, d.Projects[0].Excludes)
	assert.Equal(t, []string{"off", "t", "t"}, d.Projects[0].DisablePaths)
}
