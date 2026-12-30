package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigKeywords(t *testing.T) {
	t.Parallel()
	type want struct {
		allowFailure, when *Keyword
		ruleWhens          []Keyword
	}
	at := func(value string, line int) *Keyword {
		return &Keyword{Value: value, File: ".gitlab-ci.yml", Line: line}
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "none", yaml: "build: {}\n"},
		{
			name: "the job's own",
			yaml: "build:\n  allow_failure: true\n  when: manual\n  rules:\n    - if: $X\n    - when: never\n",
			want: want{allowFailure: at("true", 2), when: at("manual", 3), ruleWhens: []Keyword{*at("never", 6)}},
		},
		{
			name: "from the job it extends, and through references",
			yaml: ".r:\n  rules:\n    - when: manual\n.b:\n  when: manual\nbuild:\n  extends: .b\n  rules:\n    - !reference [.r, rules]\n    - when: always\n",
			want: want{when: at("manual", 5), ruleWhens: []Keyword{*at("manual", 3), *at("always", 10)}},
		},
		{
			name: "not a value: a mapping, a rule that isn't a mapping, a reference to nothing",
			yaml: "build:\n  allow_failure:\n    exit_codes: [1]\n  when: !reference [.gone, when]\n  rules: [x]\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := parse([]byte(tt.yaml))
			require.NoError(t, err)
			require.NotEmpty(t, c.Jobs)
			j := c.Jobs[len(c.Jobs)-1]
			assert.Equal(t, tt.want, want{allowFailure: j.AllowFailure, when: j.When, ruleWhens: j.Plumber.RuleWhens})
		})
	}
}

func TestConfigRules(t *testing.T) {
	t.Parallel()
	type want struct {
		rules []Rule
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "no rules", yaml: "build: {}\n"},
		{
			name: "each rule's if and when, from the job it extends",
			yaml: ".t:\n  rules:\n    - if: $CI_COMMIT_TAG\n    - when: never\nbuild:\n  extends: .t\n",
			want: want{rules: []Rule{
				{If: "$CI_COMMIT_TAG", Plumber: RuleFacts{File: ".gitlab-ci.yml", Line: 3}},
				{When: "never", Plumber: RuleFacts{File: ".gitlab-ci.yml", Line: 4}},
			}},
		},
		{
			name: "a rule about files",
			yaml: "build:\n  rules:\n    - changes: [docs/**]\n",
			want: want{rules: []Rule{{Plumber: RuleFacts{File: ".gitlab-ci.yml", Line: 3, Partial: true}}}},
		},
		{name: "a rule that isn't a mapping", yaml: "build:\n  rules: [x]\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := parse([]byte(tt.yaml))
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{rules: c.Jobs[len(c.Jobs)-1].Rules})
		})
	}
}

func TestConfigStringList(t *testing.T) {
	t.Parallel()
	type want struct {
		only []string
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "none", yaml: "build: {}\n"},
		{name: "a list", yaml: "build:\n  only: [tags, main]\n", want: want{only: []string{"tags", "main"}}},
		{name: "refs of a mapping", yaml: "build:\n  only:\n    refs: [tags]\n    variables: [$X]\n", want: want{only: []string{"tags"}}},
		{name: "a reference to nothing", yaml: "build:\n  only: !reference [.gone, only]\n"},
		{name: "an item that isn't a name", yaml: "build:\n  only: [{a: b}]\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := parse([]byte(tt.yaml))
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{only: c.Jobs[len(c.Jobs)-1].Only})
		})
	}
}

func TestConfigWorkflow(t *testing.T) {
	t.Parallel()
	type want struct {
		workflow Workflow
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "none", yaml: "build: {}\n"},
		{
			name: "its rules", yaml: "workflow:\n  rules:\n    - if: $CI_COMMIT_TAG\nbuild: {}\n",
			want: want{workflow: Workflow{Rules: []Rule{{If: "$CI_COMMIT_TAG", Plumber: RuleFacts{File: ".gitlab-ci.yml", Line: 3}}}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.workflow, config(t, tt.yaml).Workflow)
		})
	}
}

func TestConfigEnvironment(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{name: "none", yaml: "build: {}\n"},
		{name: "a name", yaml: "build:\n  environment: prod\n", want: "prod"},
		{name: "a mapping", yaml: "build:\n  environment: {name: review/$X}\n", want: "review/$X"},
		{name: "the name of the job it extends", yaml: ".t:\n  environment: {name: prod}\nbuild:\n  extends: .t\n  environment: {url: x}\n", want: "prod"},
		{name: "a mapping without a name", yaml: "build:\n  environment: {url: x}\n"},
		{name: "a reference to nothing", yaml: "build:\n  environment: !reference [.gone, environment]\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := parse([]byte(tt.yaml))
			require.NoError(t, err)
			assert.Equal(t, tt.want, c.Jobs[len(c.Jobs)-1].Environment)
		})
	}
}
