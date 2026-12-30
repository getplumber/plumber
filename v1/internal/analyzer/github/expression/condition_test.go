package expression

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNeverTrue(t *testing.T) {
	t.Parallel()
	inputs := map[string]string{"flag": "false", "empty": "", "text": "it's"}
	type want struct {
		never bool
	}
	tests := []struct {
		condition string
		want      want
	}{
		{condition: "inputs.flag == 'true'", want: want{never: true}},
		{condition: "${{ Inputs.FLAG != 'False' }}", want: want{never: true}},
		{condition: "inputs['flag'] == 'true'", want: want{never: true}},
		{condition: "inputs.empty == 'x'", want: want{never: true}},
		{condition: "inputs.text != 'it''s'", want: want{never: true}},
		{condition: "!(inputs.flag == 'false')", want: want{never: true}},
		{condition: "inputs.flag == 'x' || inputs.empty == 'x'", want: want{never: true}},
		{condition: "inputs.other == 'x' && inputs.flag == 'x'", want: want{never: true}},
		{condition: "inputs.other == 'x' || inputs.flag == 'x'"},
		{condition: "!(inputs.other == 'x')"},
		{condition: "inputs.flag == 'false' && inputs.empty == ''"},
		{condition: "inputs.flag"},
		{condition: "inputs.flag == true"},
		{condition: "inputs.flag == 1"},
		{condition: "inputs.flag.x == 'x'"},
		{condition: "inputs.flag != 'false' && github.ref == 'x'"},
		{condition: "inputs.flag != 'false' && always()"},
		{condition: "inputs.flag < 'x'"},
		{condition: "(inputs.flag == 'x'"},
		{condition: "inputs.flag == 'x' 'y'"},
		{condition: ""},
		{condition: "${{ inputs.flag == 'x' }}\n"},
		{condition: " ${{ inputs.flag == 'x' }}"},
		{condition: "${{ inputs.flag }} == ${{ 'x' }}"},
		{condition: "inputs.flag == '" + strings.Repeat("x", maxConditionLen) + "'"},
		{condition: strings.Repeat("(", 100) + "inputs.flag == 'x'" + strings.Repeat(")", 100)},
	}
	for _, tt := range tests {
		t.Run(tt.condition[:min(len(tt.condition), 40)], func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.never, NeverTrue(tt.condition, inputs))
		})
	}
}

func TestInputName(t *testing.T) {
	t.Parallel()
	type want struct {
		name string
		ok   bool
	}
	tests := []struct {
		ref  string
		want want
	}{
		{ref: "Inputs.Flag", want: want{name: "flag", ok: true}},
		{ref: "inputs"},
		{ref: "github.ref", want: want{name: "ref"}},
		{ref: "inputs.a.b", want: want{name: "a.b"}},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			t.Parallel()
			name, ok := InputName(tt.ref)
			assert.Equal(t, tt.want, want{name: name, ok: ok})
		})
	}
}

func TestExcludes(t *testing.T) {
	t.Parallel()
	facts := map[string]string{
		"github.event_name": "issues", "github.repository": Own("repository"), "fork.name": Own("fork"), "fork.is": "true", "off": "false", "none": Null,
	}
	type want struct {
		excluded bool
	}
	tests := []struct {
		condition string
		want      want
	}{
		{condition: "github.event_name == 'push'", want: want{excluded: true}},
		{condition: "${{ github.event_name != 'issues' }}", want: want{excluded: true}},
		{condition: "github.event_name == 'Issues'"},
		{condition: "github.event_name == 'push' && contains(a.b, 'x')", want: want{excluded: true}},
		{condition: "github.event_name == 'push' || contains(a.b, 'x')"},
		{condition: "contains(a.b, 'x')"},
		{condition: "!contains(a.b, 'x')"},
		{condition: "fork.name == github.repository", want: want{excluded: true}},
		{condition: "fork.name != github.repository"},
		{condition: "github.repository == 'acme/app'"},
		{condition: "github.repository != 'acme/app'"},
		{condition: "!fork.is", want: want{excluded: true}},
		{condition: "fork.is == false", want: want{excluded: true}},
		{condition: "off", want: want{excluded: true}},
		{condition: "false", want: want{excluded: true}},
		{condition: "0", want: want{excluded: true}},
		{condition: "!(github.event_name == 'issues')", want: want{excluded: true}},
		{condition: "(github.event_name == 'push') == true", want: want{excluded: true}},
		{condition: "(github.event_name == 'push') == false"},
		{condition: "contains(fromJSON('[\"push\"]'), github.event_name) == true", want: want{excluded: true}},
		{condition: "contains(a.b, 'x') == true"},
		{condition: "contains(fromJSON('[\"push\"]'), none)", want: want{excluded: true}},
		{condition: "contains('push', none)"},
		{condition: "fork.is != true", want: want{excluded: true}},
		{condition: "fork.is != 'true'"},
		{condition: "fork.is == 1"},
		{condition: "off == ''"},
		{condition: "fork.is == 'x'", want: want{excluded: true}},
		{condition: "fork.is == 'true'", want: want{excluded: true}},
		{condition: "'false'"},
		{condition: "!github.event_name != 'push'"},
		{condition: "!github.event_name == true", want: want{excluded: true}},
		{condition: "!a.b"},
		{condition: "${{ off }}\n"},
		{condition: "off\n", want: want{excluded: true}},
		{condition: "a.b == 'x'"},
		{condition: "none", want: want{excluded: true}},
		{condition: "!none"},
		{condition: "none == 'x'", want: want{excluded: true}},
		{condition: "none != 'x'"},
		{condition: "none == github.repository", want: want{excluded: true}},
		{condition: "none == false"},
		{condition: "none != null", want: want{excluded: true}},
		{condition: "contains(fromJSON('[\"push\", \"schedule\"]'), github.event_name)", want: want{excluded: true}},
		{condition: "contains(fromJSON('[\"push\", \"Issues\"]'), github.event_name)"},
		{condition: "contains(fromJSON('[\"issues_x\"]'), github.event_name)", want: want{excluded: true}},
		{condition: "contains(fromJSON(a.b), github.event_name)"},
		{condition: "contains(github.event_name, 'pull_request')", want: want{excluded: true}},
		{condition: "contains('push schedule', github.event_name)", want: want{excluded: true}},
		{condition: "startsWith(github.event_name, 'pull')", want: want{excluded: true}},
		{condition: "endsWith(github.event_name, 'target')", want: want{excluded: true}},
		{condition: "endsWith(github.event_name, 'ues')"},
		{condition: "contains(github.repository, 'x')"},
		{condition: "contains(5, 'x')"},
		{condition: "format(github.event_name, 'x')"},
		{condition: "github.event_name > 'a'"},
		{condition: "${{ off }} && true"},
		{condition: "off )"},
		{condition: "off && '" + strings.Repeat("x", maxConditionLen) + "'"},
		{condition: strings.Repeat("(", MaxDepth+1) + "off" + strings.Repeat(")", MaxDepth+1)},
		{condition: strings.Repeat("!", MaxDepth+1) + "off"},
		{condition: ""},
		{condition: ")"},
		{condition: "&& off"},
	}
	for _, tt := range tests {
		t.Run(tt.condition, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.excluded, Excludes(tt.condition, facts))
		})
	}
}

func TestText(t *testing.T) {
	t.Parallel()
	const byEvent = "${{ github.event_name == 'issues' && 'gate' || '' }}"
	type want struct {
		value string
		known bool
	}
	tests := []struct {
		name  string
		text  string
		event string
		want  want
	}{
		{name: "no expression", text: "prod", want: want{value: "prod", known: true}},
		{name: "the condition is true", text: byEvent, event: "issues", want: want{value: "gate", known: true}},
		{name: "the condition is false", text: byEvent, event: "push", want: want{known: true}},
		{name: "the first of two choices", text: "${{ github.event_name == 'issues' && 'gate' || github.ref == 'x' && 'prod' || 'dev' }}", event: "issues", want: want{value: "gate", known: true}},
		{name: "the second of two choices isn't known", text: "${{ github.event_name == 'issues' && 'gate' || github.ref == 'x' && 'prod' || 'dev' }}", event: "push", want: want{value: "${{ github.event_name == 'issues' && 'gate' || github.ref == 'x' && 'prod' || 'dev' }}"}},
		{name: "an empty first choice", text: "${{ github.event_name == 'issues' && '' || 'gate' }}", event: "issues", want: want{value: "gate", known: true}},
		{name: "a condition in parentheses", text: "${{ (github.event_name == 'issues' || github.event_name == 'x') && 'gate' || '' }}", event: "issues", want: want{value: "gate", known: true}},
		{name: "the condition isn't known", text: "${{ inputs.x && 'a' || 'b' }}", want: want{value: "${{ inputs.x && 'a' || 'b' }}"}},
		{name: "another expression", text: "${{ inputs.x }}", want: want{value: "${{ inputs.x }}"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			value, known := Text(tt.text, map[string]string{"github.event_name": tt.event})
			assert.Equal(t, tt.want, want{value: value, known: known})
		})
	}
}
