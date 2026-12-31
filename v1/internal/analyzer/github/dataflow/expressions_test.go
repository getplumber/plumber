package dataflow

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTracerExpressions(t *testing.T) {
	t.Parallel()
	inline := func(line int, text string, safeAs Transforms, sources ...Source) Expression {
		for i := range sources {
			sources[i].Conditions = []string{}
		}
		return Expression{Text: text, Sources: append([]Source{}, sources...), Line: line, SafeAs: safeAs}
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
			inline(6, "${{ a.b }}", 0, Source{Ref: "a.b"}), inline(8, "${{ true }}", 0), inline(8, "${{ c.d }}", 0, Source{Ref: "c.d"}),
		}}},
		{name: "through env", yaml: runStep("echo ${{ env.BODY }}"), want: want{expressions: []Expression{inline(6, "${{ env.BODY }}", 0, Source{Ref: body})}}},
		{name: "in heredocs", yaml: runStep("cat <<\"A\"\n${{ toJSON(a.b) }}\nA\ncat <<B\n${{ a.b }}\nB"), want: want{expressions: []Expression{
			inline(7, "${{ toJSON(a.b) }}", InJSON, Source{Ref: "a.b", Transforms: InJSON | JSONLiteral}), inline(10, "${{ a.b }}", 0, Source{Ref: "a.b"}),
		}}},
		{name: "in a heredoc that a block writes", yaml: runStep("{ cat; } <<'A'\n${{ toJSON(a.b) }}\nA"), want: want{expressions: []Expression{inline(7, "${{ toJSON(a.b) }}", InJSON, Source{Ref: "a.b", Transforms: InJSON | JSONLiteral})}}},
		{name: "in a heredoc that a shell runs", yaml: runStep("bash <<'A'\n${{ toJSON(a.b) }}\nA"), want: want{expressions: []Expression{inline(7, "${{ toJSON(a.b) }}", 0, Source{Ref: "a.b", Transforms: InJSON | JSONLiteral})}}},
		{
			name: "in JSON, then decoded",
			yaml: "env: {J: \"${{ toJSON(a.b) }}\"}\n" + runStep("echo ${{ env.J }} ${{ fromJSON(env.J) }}"),
			want: want{expressions: []Expression{inline(7, "${{ env.J }}", 0, Source{Ref: "a.b", Transforms: InJSON | JSONLiteral}), inline(7, "${{ fromJSON(env.J) }}", 0, Source{Ref: "a.b"})}},
		},
		{
			name: "in JSON, with text around it",
			yaml: "env: {J: \"b=${{ toJSON(a.b) }}\"}\n" + runStep("cat <<'A'\n${{ env.J }}\n${{ format('{0}', toJSON(c.d)) }}\nA"),
			want: want{expressions: []Expression{inline(8, "${{ env.J }}", InJSON, Source{Ref: "a.b", Transforms: InJSON}), inline(9, "${{ format('{0}', toJSON(c.d)) }}", InJSON, Source{Ref: "c.d", Transforms: InJSON})}},
		},
		{
			name: "in JSON, in the code of a github-script",
			yaml: "jobs:\n  a:\n    steps:\n      - {uses: actions/github-script@v8, with: {script: \"f(${{ toJSON(a.b) }})\"}}\n",
			want: want{expressions: []Expression{inline(4, "${{ toJSON(a.b) }}", JSONLiteral, Source{Ref: "a.b", Transforms: InJSON | JSONLiteral})}},
		},
		{
			name: "through an output, in JSON",
			yaml: "jobs:\n  a:\n    steps:\n      - id: s\n        env: {T: \"${{ toJSON(a.b) }}\"}\n        run: echo \"t=$T\" >> $GITHUB_OUTPUT\n      - run: echo ${{ steps.s.outputs.t }}\n", want: want{expressions: []Expression{inline(7, "${{ steps.s.outputs.t }}", 0, Source{Ref: "a.b", Transforms: InJSON})}},
		},
		{
			name: "through an output with characters replaced",
			yaml: "jobs:\n  a:\n    steps:\n      - id: s\n        env: {T: \"${{ a.b }}\"}\n        run: echo \"t=${T//x/}\" >> $GITHUB_OUTPUT\n      - run: echo ${{ steps.s.outputs.t }}\n",
			want: want{expressions: []Expression{inline(7, "${{ steps.s.outputs.t }}", 0, Source{Ref: "a.b", Transforms: Replaced})}},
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
