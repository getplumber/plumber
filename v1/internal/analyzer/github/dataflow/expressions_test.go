package dataflow

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTracerExpressions(t *testing.T) {
	t.Parallel()
	inline := func(line int, text string, literal bool, sources ...Source) Expression {
		for i := range sources {
			sources[i].Conditions = []string{}
		}
		return Expression{Text: text, Sources: append([]Source{}, sources...), Line: line, Literal: literal}
	}
	type want struct {
		expressions []Expression
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "none", yaml: runStep("echo $BODY")},
		{name: "on their lines", yaml: runStep("echo ${{ a.b }}\n\necho ${{ true }} ${{\n c.d }}"), want: want{expressions: []Expression{
			inline(6, "${{ a.b }}", false, Source{Ref: "a.b"}), inline(8, "${{ true }}", false), inline(8, "${{ c.d }}", false, Source{Ref: "c.d"}),
		}}},
		{name: "through env", yaml: runStep("echo ${{ env.BODY }}"), want: want{expressions: []Expression{inline(6, "${{ env.BODY }}", false, Source{Ref: body})}}},
		{name: "in heredocs", yaml: runStep("cat <<\"A\"\n${{ toJSON(a.b) }}\nA\ncat <<B\n${{ a.b }}\nB"), want: want{expressions: []Expression{
			inline(7, "${{ toJSON(a.b) }}", true, Source{Ref: "a.b", Transforms: InJSON}), inline(10, "${{ a.b }}", false, Source{Ref: "a.b"}),
		}}},
		{name: "in a heredoc that a block writes", yaml: runStep("{ cat; } <<'A'\n${{ toJSON(a.b) }}\nA"), want: want{expressions: []Expression{inline(7, "${{ toJSON(a.b) }}", true, Source{Ref: "a.b", Transforms: InJSON})}}},
		{name: "in a heredoc that a shell runs", yaml: runStep("bash <<'A'\n${{ toJSON(a.b) }}\nA"), want: want{expressions: []Expression{inline(7, "${{ toJSON(a.b) }}", false, Source{Ref: "a.b", Transforms: InJSON})}}},
		{
			name: "in JSON, then decoded",
			yaml: "env: {J: \"${{ toJSON(a.b) }}\"}\n" + runStep("echo ${{ env.J }} ${{ fromJSON(env.J) }}"),
			want: want{expressions: []Expression{inline(7, "${{ env.J }}", false, Source{Ref: "a.b", Transforms: InJSON}), inline(7, "${{ fromJSON(env.J) }}", false, Source{Ref: "a.b"})}},
		},
		{
			name: "through an output with characters replaced",
			yaml: "jobs:\n  a:\n    steps:\n      - id: s\n        env: {T: \"${{ a.b }}\"}\n        run: echo \"t=${T//x/}\" >> $GITHUB_OUTPUT\n      - run: echo ${{ steps.s.outputs.t }}\n",
			want: want{expressions: []Expression{inline(7, "${{ steps.s.outputs.t }}", false, Source{Ref: "a.b", Transforms: Replaced})}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tracer, job, step := lastStep(t, tt.yaml)
			got, limit := tracer.Expressions(job, step)
			assert.Empty(t, limit)
			assert.Equal(t, tt.want.expressions, got)
		})
	}
}

func TestTracerStep(t *testing.T) {
	t.Parallel()
	type want struct {
		sources []Source
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{
			name: "the output of a step, read twice",
			yaml: "jobs:\n  j:\n    steps:\n      - {id: s, run: 'echo \"o=${{ a.b }}\" >> $GITHUB_OUTPUT'}\n      - run: echo ${{ steps.s.outputs.o }}\n",
			want: want{sources: []Source{{Ref: "a.b", Conditions: []string{}}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tracer, job, step := lastStep(t, tt.yaml)
			for range 2 {
				got, _ := tracer.Expressions(job, step)
				assert.Equal(t, tt.want.sources, got[0].Sources)
			}
		})
	}
}
