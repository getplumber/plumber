package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseConfigTasks(t *testing.T) {
	t.Parallel()
	type want struct {
		tasks    []Task
		config   TaskConfig
		settings TaskSettings
	}
	tests := []struct {
		name string
		data string
		want want
	}{
		{name: "nothing"},
		{
			name: "tasks, with one alias, several or none",
			data: "[tasks]\nfmt = 'x'\n[tasks.build]\nalias = ['b', 'bld']\n[tasks.lint]\nalias = 'l'\n",
			want: want{tasks: []Task{{Name: "build", Alias: []string{"b", "bld"}}, {Name: "fmt"}, {Name: "lint", Alias: []string{"l"}}}},
		},
		{
			name: "an empty list isn't a missing one",
			data: "[task_config]\nincludes = []\nexcludes = ['a']\ncascade = false\n",
			want: want{config: TaskConfig{Includes: []string{}, Excludes: []string{"a"}, Cascade: new(false)}},
		},
		{name: "a list that isn't one", data: "[task_config]\nincludes = 'a'\n"},
		{
			name: "settings, in each form mise reads",
			data: "[settings]\ntask.skip = ['a']\n'task.skip' = ['b']\ntask_skip = ['c']\ntask_disable_paths = ['d']\n",
			want: want{settings: TaskSettings{Skip: []string{"a", "b", "c"}, DisablePaths: []string{"d"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := ParseConfig("mise.toml", []byte(tt.data))
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{tasks: c.Tasks, config: c.TaskConfig, settings: c.Settings.Task})
		})
	}
}

func TestParseTaskFile(t *testing.T) {
	t.Parallel()
	got, err := ParseTaskFile("t.toml", []byte("lint = 'x'\n"))
	require.NoError(t, err)
	assert.Equal(t, &TaskFile{Tasks: []Task{{Name: "lint"}}}, got)
	_, err = ParseTaskFile("t.toml", []byte("["))
	assert.Error(t, err)
}

func TestScriptAliases(t *testing.T) {
	t.Parallel()
	for script, want := range map[string][]string{
		"#!/bin/sh\n#MISE alias=\"t\"\r\n# [MISE] alias=[\"u\", \"v\"]\n": {"t", "u", "v"},
		"// MISE alias='m'":                {"m"},
		"  // MISE alias = \"m\"":          {"m"},
		":: MISE alias=\"c\"\n#MISE a = [": {"c"},
		"#MISE description=\"x\"":          nil,
		"# mise alias=\"x\"":               nil,
	} {
		assert.Equal(t, want, ScriptAliases([]byte(script)), script)
	}
}

func TestScriptTask(t *testing.T) {
	t.Parallel()
	for script, want := range map[string]string{
		"lint": "lint", "db/up.SH": "db:up", "notes.txt": "notes.txt", "a.b/c": "a.b:c", "test/_default": "test", "test/_default.py": "test", "_default": "",
	} {
		assert.Equal(t, want, ScriptTask(script), script)
	}
}
