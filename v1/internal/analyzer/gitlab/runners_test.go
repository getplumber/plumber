package gitlab

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/capability"
	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/internal/runner"
	"github.com/getplumber/plumber/v1/pkg/config"
	"github.com/getplumber/plumber/v1/pkg/config/control"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func ciOf(t *testing.T, main string, includes ...model.Source) *model.Config {
	t.Helper()
	c, err := model.Build(model.Decode(ConfigPath, []byte(main)), includes)
	require.NoError(t, err)
	return c
}

func included(file, kind, location, project string) model.Source {
	s := model.Decode(file, []byte("scan:\n  script: x\n"))
	s.Origin = model.Origin{Kind: kind, Location: location, Project: project}
	return s
}

func TestRunnersJudge(t *testing.T) {
	t.Parallel()
	on := control.Toggle{Enabled: true}
	settings := configgitlab.AuthorizedRunners{Toggle: on, AppliesTo: configgitlab.RunnerScope{AllJobs: true}, ForbiddenLabels: []string{"shared"}}
	ci := "a:\n  tags: [shared]\n  script: x\n"
	other := policy.Check{Name: "debug_trace", Config: on}
	type want struct {
		controls []policy.Control
	}
	tests := []struct {
		name     string
		controls []policy.Control
		want     want
	}{
		{name: "the check doesn't run", controls: []policy.Control{{Name: "pipeline", Checks: []policy.Check{other}}}, want: want{[]policy.Control{{Name: "pipeline", Checks: []policy.Check{other}}}}},
		{
			name:     "the verdicts go in the check",
			controls: []policy.Control{{Name: "container"}, {Name: "pipeline", Checks: []policy.Check{other, {Name: authorizedRunners, Config: settings}}}},
			want: want{[]policy.Control{{Name: "container"}, {Name: "pipeline", Checks: []policy.Check{other, {Name: authorizedRunners, Config: runnerCheck{Enabled: true, Verdicts: []runner.Verdict{{
				Status: runner.Unauthorized, Job: "a", File: ConfigPath, Line: 2, Runner: "shared",
				Message: "Job `a` asks for the runner label `shared`, and `shared` is a forbidden label.",
			}}}}}}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := runners{log: zerolog.Nop(), settings: settings}
			before := fmt.Sprint(tt.controls)
			got := r.judge(tt.controls, ciOf(t, ci))
			assert.Equal(t, tt.want, want{controls: got})
			assert.Equal(t, before, fmt.Sprint(tt.controls), "the controls given stay as they are")
		})
	}
}

func TestRunnersVerdicts(t *testing.T) {
	t.Parallel()
	on := control.Toggle{Enabled: true}
	type want struct {
		verdicts []runner.Verdict
		logs     string
	}
	tests := []struct {
		name     string
		settings configgitlab.AuthorizedRunners
		declared []config.Capability
		host     string
		ci       string
		files    fstest.MapFS
		want     want
	}{
		{
			name:     "gitlab.com, untagged secrets job",
			settings: configgitlab.AuthorizedRunners{Toggle: on, ForbidGithubOrGitlabHostedRunners: true},
			host:     hostedHost,
			ci:       "deploy:\n  secrets: {}\n  script: x\nbuild:\n  script: make\nbridge:\n  trigger: x\n  secrets: {}\n",
			want: want{verdicts: []runner.Verdict{{
				Status: runner.Unauthorized, Job: "deploy", File: ConfigPath, Line: 1,
				Message: "Job `deploy` has the capability `secrets_access` (`gitlab-secrets`) and asks for no runner tag, which a GitLab.com hosted runner can pick up.",
			}}},
		},
		{
			name:     "self-managed, untagged",
			settings: configgitlab.AuthorizedRunners{Toggle: on, ForbidGithubOrGitlabHostedRunners: true},
			host:     "gitlab.example.com",
			ci:       "deploy:\n  secrets: {}\n  script: x\n",
			want:     want{verdicts: []runner.Verdict{}},
		},
		{
			name:     "offline, the host isn't known",
			settings: configgitlab.AuthorizedRunners{Toggle: on, ForbidGithubOrGitlabHostedRunners: true},
			ci:       "deploy:\n  secrets: {}\n  script: x\n",
			want: want{
				verdicts: []runner.Verdict{},
				logs:     "gitlab: offline, the GitLab host isn't known, so forbid_github_or_gitlab_hosted_runners doesn't flag the GitLab.com hosted runners",
			},
		},
		{
			name:     "a declared capability, a matrix and a wrapper script",
			settings: configgitlab.AuthorizedRunners{Toggle: on, AppliesTo: configgitlab.RunnerScope{Capabilities: []string{"deploy"}}, AuthorizedRunners: []configgitlab.AuthorizedRunner{{Labels: []string{"corp-*"}}}},
			declared: []config.Capability{{Name: "deploy", Recognizers: []config.Recognizer{{Tool: "helm", Commands: []string{"helm *"}}, {Tool: "bad", Commands: []string{"[x"}}}}},
			ci:       "release:\n  tags: [\"$POOL\"]\n  parallel:\n    matrix:\n      - POOL: [corp-a, shared]\n  script: ./ci/deploy.sh\n",
			files:    fstest.MapFS{"ci/deploy.sh": {Data: []byte("helm upgrade app .\n")}},
			want: want{
				verdicts: []runner.Verdict{{
					Status: runner.Unauthorized, Job: "release", File: ConfigPath, Line: 2, Runner: "shared",
					Message: "Job `release` has the capability `deploy` (`helm`) and in the matrix combination `POOL=shared` asks for the runner label `shared`, which satisfies no authorized runner.",
				}},
				logs: `gitlab: capability "deploy": recognizer "bad": commands pattern "[x" isn't a valid glob, so it's skipped: unclosed character class`,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			r := runners{log: zerolog.New(&logs), settings: tt.settings, declared: tt.declared, host: tt.host}
			if tt.files != nil {
				r.files = tt.files
			}
			got := r.verdicts(ciOf(t, tt.ci))
			assert.Equal(t, tt.want, want{verdicts: got, logs: messages(t, &logs)})
		})
	}
}

func messages(t *testing.T, logs *bytes.Buffer) string {
	t.Helper()
	var out []string
	for line := range strings.Lines(logs.String()) {
		_, msg, ok := strings.Cut(line, `"message":"`)
		require.True(t, ok, line)
		msg, _, _ = strings.Cut(msg, `"}`)
		out = append(out, strings.ReplaceAll(msg, `\"`, `"`))
	}
	return strings.Join(out, "\n")
}

func TestSubjects(t *testing.T) {
	t.Parallel()
	type want struct {
		subjects capability.Subjects
		wrapped  []string
	}
	tests := []struct {
		name     string
		ci       string
		includes []model.Source
		job      string
		want     want
	}{
		{
			name: "the default image and a container run",
			ci:   "image: alpine:3\na:\n  script: [\"docker run --rm ghcr.io/x/y:1 z\", \"./a.sh && ./a.sh\"]\n  artifacts: {reports: {sast: s}}\n",
			job:  "a",
			want: want{
				subjects: capability.Subjects{
					Images:   []string{"docker.io/alpine", "ghcr.io/x/y"},
					Reports:  []string{"sast"},
					Keywords: []string{"artifacts", "script"},
					Lines:    []string{"docker run --rm ghcr.io/x/y:1 z", "./a.sh && ./a.sh"},
				},
				wrapped: []string{"read a.sh"},
			},
		},
		{
			name: "no default image",
			ci:   "image: alpine\na:\n  inherit: {default: false}\n  script: x\n",
			job:  "a",
			want: want{subjects: capability.Subjects{Keywords: []string{"inherit", "script"}, Lines: []string{"x"}}},
		},
		{
			name:     "a template",
			ci:       "include:\n  - template: Jobs/Secret-Detection.gitlab-ci.yml\n",
			includes: []model.Source{included("t.yml", "template", "Jobs/Secret-Detection.gitlab-ci.yml", "")},
			job:      "scan",
			want:     want{subjects: capability.Subjects{Templates: []string{"Jobs/Secret-Detection.gitlab-ci.yml"}, Keywords: []string{"script"}, Lines: []string{"x"}}},
		},
		{
			name:     "a component, without its version",
			ci:       "include:\n  - component: gitlab.com/c/sd/sd@1.0\n",
			includes: []model.Source{included("c.yml", componentType, "gitlab.com/c/sd/sd@1.0", "")},
			job:      "scan",
			want:     want{subjects: capability.Subjects{Components: []string{"gitlab.com/c/sd/sd"}, Keywords: []string{"script"}, Lines: []string{"x"}}},
		},
		{
			name:     "a project",
			ci:       "include:\n  - project: sec/ci\n    file: ci.yml\n",
			includes: []model.Source{included("p.yml", "project", "ci.yml", "sec/ci")},
			job:      "scan",
			want:     want{subjects: capability.Subjects{Projects: []string{"sec/ci"}, Keywords: []string{"script"}, Lines: []string{"x"}}},
		},
		{
			name:     "a project with no project",
			ci:       "include:\n  - project: sec/ci\n    file: ci.yml\n",
			includes: []model.Source{included("p.yml", "project", "ci.yml", "")},
			job:      "scan",
			want:     want{subjects: capability.Subjects{Keywords: []string{"script"}, Lines: []string{"x"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ci := ciOf(t, tt.ci, tt.includes...)
			i := 0
			for ci.Jobs[i].Name != tt.job {
				i++
			}
			got := subjects(ci, ci.Jobs[i], ci.Runs(tt.job), func(name string) []string { return []string{"read " + name} })
			wrapped := got.Wrapped()
			got.Wrapped = nil
			assert.Equal(t, tt.want, want{subjects: *got, wrapped: wrapped})
		})
	}
}

func TestRunnersWrappers(t *testing.T) {
	t.Parallel()
	files := fstest.MapFS{
		"a.sh":   {Data: []byte("# c\nvault kv get x\n")},
		"big.sh": {Data: bytes.Repeat([]byte("x"), maxWrapperBytes+1)},
	}
	type want struct {
		lines []string
		logs  string
	}
	tests := []struct {
		name  string
		files fstest.MapFS
		path  string
		want  want
	}{
		{name: "read", files: files, path: "a.sh", want: want{lines: []string{"vault kv get x"}}},
		{name: "missing", files: files, path: "b.sh", want: want{logs: "gitlab: the script b.sh isn't read: open b.sh: file does not exist"}},
		{name: "too big", files: files, path: "big.sh", want: want{logs: "gitlab: the script big.sh is over 256 KiB and isn't read"}},
		{name: "no files", path: "a.sh"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			r := runners{log: zerolog.New(&logs).Level(zerolog.DebugLevel)}
			if tt.files != nil {
				r.files = tt.files
			}
			read := r.wrappers()
			got := read(tt.path)
			assert.Equal(t, got, read(tt.path), "a second read gives the same lines")
			assert.Equal(t, tt.want, want{lines: got, logs: messages(t, &logs)})
		})
	}
}

func TestAsks(t *testing.T) {
	t.Parallel()
	type want struct {
		asks []runner.Ask
	}
	tests := []struct {
		name string
		ci   string
		want want
	}{
		{name: "untagged", ci: "a:\n  script: x\n", want: want{[]runner.Ask{{Labels: []string{}, File: ConfigPath, Line: 1}}}},
		{name: "tagged", ci: "a:\n  script: x\n  tags: [corp, linux]\n", want: want{[]runner.Ask{{Labels: []string{"corp", "linux"}, File: ConfigPath, Line: 3}}}},
		{
			name: "a matrix the tags read",
			ci:   "a:\n  tags: [\"${POOL}-$OS\", x]\n  parallel:\n    matrix:\n      - {POOL: b, OS: linux}\n      - {POOL: a, OS: linux}\n      - {POOL: a, OS: linux, N: 1}\n",
			want: want{[]runner.Ask{
				{Labels: []string{"a-linux", "x"}, Matrix: map[string]string{"OS": "linux", "POOL": "a"}, File: ConfigPath, Line: 2},
				{Labels: []string{"b-linux", "x"}, Matrix: map[string]string{"OS": "linux", "POOL": "b"}, File: ConfigPath, Line: 2},
			}},
		},
		{
			name: "a matrix the tags read in part",
			ci:   "a:\n  tags: [\"$POOL-$ZONE\"]\n  parallel:\n    matrix:\n      - {POOL: a}\n",
			want: want{[]runner.Ask{{Labels: []string{"a-$ZONE"}, Matrix: map[string]string{"POOL": "a"}, File: ConfigPath, Line: 2}}},
		},
		{
			name: "a matrix the tags don't read",
			ci:   "a:\n  tags: [corp]\n  parallel:\n    matrix:\n      - {POOL: a}\n",
			want: want{[]runner.Ask{{Labels: []string{"corp"}, File: ConfigPath, Line: 2}}},
		},
		{
			name: "too many combinations",
			ci:   "a:\n  tags: [\"$N\"]\n  parallel:\n    matrix:\n      - N: [" + numbers(maxCombinations+1) + "]\n",
			want: want{[]runner.Ask{{Labels: []string{"$N"}, File: ConfigPath, Line: 2}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ci := ciOf(t, tt.ci)
			assert.Equal(t, tt.want, want{asks: asks(ci.Jobs[0], ci.Runs("a"))})
		})
	}
}

func numbers(n int) string {
	items := make([]string, n)
	for i := range items {
		items[i] = strconv.Itoa(i)
	}
	return strings.Join(items, ", ")
}
