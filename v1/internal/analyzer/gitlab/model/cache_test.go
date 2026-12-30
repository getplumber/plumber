package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigCaches(t *testing.T) {
	t.Parallel()
	const file = ".gitlab-ci.yml"
	facts := func(name string, line int) CacheFacts {
		return CacheFacts{File: file, Line: line, Name: name, Stored: true}
	}
	type want struct {
		caches []Cache
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "none", yaml: "build: {}\n"},
		{name: "without a key", yaml: "build:\n  cache:\n    paths: [a]\n", want: want{caches: []Cache{{Plumber: facts("default", 3)}}}},
		{name: "without files", yaml: "build:\n  cache:\n    key: a\n", want: want{caches: []Cache{{Plumber: CacheFacts{File: file, Line: 3, Name: "a"}}}}},
		{
			name: "every field",
			yaml: "build:\n  cache:\n    key: a\n    untracked: true\n    policy: pull\n    unprotect: true\n    fallback_keys: [b, c]\n",
			want: want{caches: []Cache{{Unprotect: &Keyword{Value: "true", File: file, Line: 6}, Policy: "pull", FallbackKeys: []string{"b", "c"}, Plumber: facts("a", 3)}}},
		},
		{name: "a list", yaml: "build:\n  cache:\n    - {key: a, paths: [x]}\n    - {key: b, paths: [y]}\n    - z\n", want: want{caches: []Cache{{Plumber: facts("a", 3)}, {Plumber: facts("b", 4)}}}},
		{name: "a key from files", yaml: "build:\n  cache:\n    key: {files: [x, y], prefix: p}\n    paths: [a]\n", want: want{caches: []Cache{{Plumber: facts("p of x, y", 3)}}}},
		{name: "a key that isn't found", yaml: "build:\n  cache:\n    key: !reference [.gone, key]\n    paths: [a]\n", want: want{caches: []Cache{{Plumber: facts("", 3)}}}},
		{name: "of the root", yaml: "cache: {key: r, paths: [a]}\nbuild: {}\n", want: want{caches: []Cache{{Plumber: facts("r", 1)}}}},
		{name: "of default, before the root's", yaml: "cache: {key: r, paths: [a]}\ndefault:\n  cache: {key: d, paths: [a]}\nbuild: {}\n", want: want{caches: []Cache{{Plumber: facts("d", 3)}}}},
		{name: "of default, not inherited", yaml: "default:\n  cache: {key: d, paths: [a]}\nbuild:\n  inherit: {default: false}\n"},
		{name: "of default, replaced whole", yaml: "default:\n  cache: {key: d, paths: [a]}\nbuild:\n  cache: {policy: pull}\n", want: want{caches: []Cache{{Policy: "pull", Plumber: CacheFacts{File: file, Line: 4, Name: "default"}}}}},
		{name: "turned off", yaml: "default:\n  cache: {key: d, paths: [a]}\nbuild:\n  cache: []\n"},
		{
			name: "completed by the job it extends",
			yaml: ".b:\n  cache: {key: b, paths: [a], unprotect: true}\nbuild:\n  extends: .b\n  cache:\n    policy: pull\n",
			want: want{caches: []Cache{{Unprotect: &Keyword{Value: "true", File: file, Line: 2}, Policy: "pull", Plumber: facts("b", 6)}}},
		},
		{name: "a key completed by the job it extends", yaml: ".b:\n  cache: {key: {files: [l], prefix: p}, paths: [a]}\nbuild:\n  extends: .b\n  cache:\n    key: {prefix: q}\n", want: want{caches: []Cache{{Plumber: facts("q of l", 6)}}}},
		{name: "keys from files, in a list", yaml: "build:\n  cache:\n    - {key: {files: [x]}, paths: [a]}\n    - {key: {files_commits: [x]}, paths: [a]}\n", want: want{caches: []Cache{{Plumber: facts("x", 3)}, {Plumber: facts("x (cache 2)", 4)}}}},
		{name: "a reference replaces the cache it extends", yaml: ".c:\n  cache: {key: c, paths: [a]}\n.b:\n  cache: {key: b, paths: [a], unprotect: true}\nbuild:\n  extends: .b\n  cache: !reference [.c, cache]\n", want: want{caches: []Cache{{Plumber: facts("c", 2)}}}},
		{name: "a reference of the job it extends is replaced", yaml: ".c:\n  cache: {key: c, paths: [a]}\n.b:\n  cache: !reference [.c, cache]\nbuild:\n  extends: .b\n  cache: {untracked: true}\n", want: want{caches: []Cache{{Plumber: facts("default", 7)}}}},
		{name: "a reference to nothing isn't the default", yaml: "default:\n  cache: {key: d, paths: [a]}\nbuild:\n  cache: !reference [.gone, cache]\n"},
		{name: "no path left", yaml: "build:\n  cache:\n    key: a\n    paths: []\n    untracked: false\n", want: want{caches: []Cache{{Plumber: CacheFacts{File: file, Line: 3, Name: "a"}}}}},
		{name: "a trigger job", yaml: "default:\n  cache: {key: d, paths: [a]}\nbuild:\n  trigger: g/p\n"},
		{name: "a list of the job it extends, replaced", yaml: ".b:\n  cache:\n    - {key: b, paths: [a]}\nbuild:\n  extends: .b\n  cache: {key: c, paths: [a]}\n", want: want{caches: []Cache{{Plumber: facts("c", 6)}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := parse([]byte(tt.yaml))
			require.NoError(t, err)
			require.NotEmpty(t, c.Jobs)
			assert.Equal(t, tt.want, want{caches: c.Jobs[len(c.Jobs)-1].Caches})
		})
	}
}

func TestLocateCaches(t *testing.T) {
	t.Parallel()
	const merged = "build:\n  cache:\n    key: a\n    paths: [x]\n    unprotect: true\n"
	type want struct {
		file            string
		line, unprotect int
	}
	tests := []struct {
		name string
		main string
		want want
	}{
		{name: "from the file", main: "\n\nbuild:\n  cache:\n    key: a\n    paths: [x]\n\n    unprotect: true\n", want: want{file: ".gitlab-ci.yml", line: 5, unprotect: 8}},
		{name: "another cache in the file: the job's line", main: "\n\nbuild:\n  cache:\n    key: b\n    paths: [x]\n", want: want{file: ".gitlab-ci.yml", line: 3, unprotect: 3}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := Resolve(Decode(".gitlab-ci.yml", []byte(tt.main)), nil, []byte(merged))
			require.NoError(t, err)
			require.Len(t, c.Jobs[0].Caches, 1)
			got := c.Jobs[0].Caches[0]
			assert.Equal(t, tt.want, want{file: got.Unprotect.File, line: got.Plumber.Line, unprotect: got.Unprotect.Line})
		})
	}
}

func TestConfigExpandCaches(t *testing.T) {
	t.Parallel()
	type want struct {
		name, policy string
		fallback     []string
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{
			name: "the variables of the file",
			yaml: "variables: {DEPS: npm, HOW: push}\nbuild:\n  variables: {HOW: pull}\n  cache: {key: $DEPS-1, policy: $HOW, fallback_keys: [\"${DEPS}\"]}\n",
			want: want{name: "npm-1", policy: "pull", fallback: []string{"npm"}},
		},
		{
			name: "braces, kept when a letter follows",
			yaml: "build:\n  cache: {key: \"${CI_COMMIT_REF_SLUG}-${A}${B}\", fallback_keys: [\"${A}b\"]}\n",
			want: want{name: "$CI_COMMIT_REF_SLUG-$A$B", fallback: []string{"${A}b"}},
		},
		{name: "a value of the settings isn't shown", yaml: "build:\n  cache: {key: $SECRET}\n", want: want{name: "$SECRET"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := parse([]byte(tt.yaml))
			require.NoError(t, err)
			c.Expand(map[string]Variable{"SECRET": {Value: "s3cret"}})
			got := c.Jobs[0].Caches[0]
			assert.Equal(t, tt.want, want{name: got.Plumber.Name, policy: got.Policy, fallback: got.FallbackKeys})
		})
	}
}
