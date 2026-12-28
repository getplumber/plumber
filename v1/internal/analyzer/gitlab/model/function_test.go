package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFunctions(t *testing.T) {
	t.Parallel()
	type want struct {
		functions []Function
	}
	fn := func(ref, kind string, line int) Function {
		return Function{Ref: ref, Kind: kind, File: ".gitlab-ci.yml", Line: line}
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "no run", yaml: "build:\n  script: [x]\n"},
		{name: "run is not a list", yaml: "build:\n  run: x\n"},
		{
			name: "func, then the deprecated step key",
			yaml: "build:\n  run:\n    - name: a\n      func: registry.gitlab.com/g/a:1\n    - step: gitlab.com/g/b@v1\n    - func: \"\"\n      step: ./local\n",
			want: want{functions: []Function{
				fn("registry.gitlab.com/g/a:1", "remote", 4),
				fn("gitlab.com/g/b@v1", "remote", 5),
				fn("./local", "local", 7),
			}},
		},
		{
			name: "steps that name no function",
			yaml: "build:\n  run:\n    - name: a\n      script: x\n    - func: null\n    - just a string\n",
		},
		{
			name: "a step or a func that can't be resolved stays in, unresolved",
			yaml: "build:\n  run:\n    - !reference [.missing, run]\n    - func: !reference [.gone, func]\n",
			want: want{functions: []Function{
				{Ref: "!reference [.missing, run]", Kind: "remote", File: ".gitlab-ci.yml", Line: 3, Unresolved: true},
				{Ref: "!reference [.gone, func]", Kind: "remote", File: ".gitlab-ci.yml", Line: 4, Unresolved: true},
			}},
		},
		{
			name: "builtin and absolute local",
			yaml: "build:\n  run:\n    - func: builtin://greet\n    - func: /abs/greet\n    - func: ../up/greet\n",
			want: want{functions: []Function{
				fn("builtin://greet", "builtin", 3),
				fn("/abs/greet", "local", 4),
				fn("../up/greet", "local", 5),
			}},
		},
		{
			name: "structured git references",
			yaml: "build:\n  run:\n" +
				"    - func:\n        git: {url: \"https://user:tok@gitlab.com/g/p.git\", rev: main}\n" +
				"    - func:\n        git: {url: gitlab.com/g/p/, rev: 1, dir: /a/b/, file: f.yml}\n" +
				"    - func:\n        git: {url: gitlab.com/g/p, rev: v1, file: f.yml}\n" +
				"    - func:\n        git: {url: gitlab.com/g/p, rev: v1, dir: d}\n",
			want: want{functions: []Function{
				fn("gitlab.com/g/p@main", "remote", 4),
				fn("gitlab.com/g/p/-/a/b/f.yml@1", "remote", 6),
				fn("gitlab.com/g/p/-/f.yml@v1", "remote", 8),
				fn("gitlab.com/g/p/-/d@v1", "remote", 10),
			}},
		},
		{
			name: "structured OCI reference",
			yaml: "build:\n  run:\n    - func:\n        oci: {registry: \"registry.gitlab.com/\", repository: /g/p/echo/, tag: 1.0}\n",
			want: want{functions: []Function{fn("registry.gitlab.com/g/p/echo:1", "remote", 4)}},
		},
		{
			name: "unreadable references stay, as JSON",
			yaml: "build:\n  run:\n" +
				"    - func:\n        git: {url: gitlab.com/g/p}\n" +
				"    - func:\n        oci: {registry: r}\n" +
				"    - func:\n        http: x\n        oci: y\n" +
				"    - func: [a, b]\n" +
				"    - func: {git: x}\n",
			want: want{functions: []Function{
				fn(`{"git":{"url":"gitlab.com/g/p"}}`, "remote", 4),
				fn(`{"oci":{"registry":"r"}}`, "remote", 6),
				fn(`{"http":"x","oci":"y"}`, "remote", 8),
				fn(`["a","b"]`, "remote", 10),
				fn(`{"git":"x"}`, "remote", 11),
			}},
		},
		{
			name: "a value JSON can't encode",
			yaml: "build:\n  run:\n    - func: [.inf]\n",
			want: want{functions: []Function{fn("[+Inf]", "remote", 3)}},
		},
		{
			name: "run from extends",
			yaml: ".base:\n  run:\n    - func: registry.gitlab.com/g/a:1\nbuild:\n  extends: .base\n",
			want: want{functions: []Function{fn("registry.gitlab.com/g/a:1", "remote", 3)}},
		},
		{
			name: "run from a reference",
			yaml: ".steps:\n  - func: registry.gitlab.com/g/b:1\nbuild:\n  run: !reference [.steps]\n",
			want: want{functions: []Function{fn("registry.gitlab.com/g/b:1", "remote", 2)}},
		},
		{
			name: "run of an unresolved reference",
			yaml: "build:\n  run: !reference [.missing, run]\n",
			want: want{functions: []Function{{Ref: "!reference [.missing, run]", Kind: "remote", File: ".gitlab-ci.yml", Line: 2, Unresolved: true}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := config(t, tt.yaml)
			assert.Equal(t, tt.want.functions, c.Jobs[0].Plumber.Functions)
		})
	}
}
