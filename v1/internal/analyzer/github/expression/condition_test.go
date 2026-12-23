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
		{condition: "inputs.flag == '" + strings.Repeat("x", 1000) + "'"},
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
