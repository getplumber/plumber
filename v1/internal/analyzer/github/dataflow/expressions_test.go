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
			name: "a field of an event in JSON",
			yaml: "env: {J: \"${{ toJSON(github.event) }}\"}\n" + runStep("echo ${{ fromJSON(env.J).issue.title }} ${{ toJSON(fromJSON(env.J).repository) }}"),
			want: want{expressions: []Expression{
				inline(7, "${{ fromJSON(env.J).issue.title }}", 0, Source{Ref: "github.event.issue.title"}),
				inline(7, "${{ toJSON(fromJSON(env.J).repository) }}", 0, Source{Ref: "github.event.repository", Transforms: InJSON | JSONLiteral}),
			}},
		},
		{
			name: "a field of a larger object that holds the event",
			yaml: "env: {J: \"{'e': ${{ toJSON(github.event) }}}\"}\n" + runStep("echo ${{ toJSON(fromJSON(env.J).e) }}"),
			want: want{expressions: []Expression{inline(7, "${{ toJSON(fromJSON(env.J).e) }}", 0, Source{Ref: "github.event", Transforms: InJSON | JSONLiteral | Extracted})}},
		},
		{
			name: "a field of an object of the event in JSON",
			yaml: "env: {J: \"${{ toJSON(github.event.pull_request.head) }}\"}\n" + runStep("echo ${{ fromJSON(env.J).ref }}"),
			want: want{expressions: []Expression{inline(7, "${{ fromJSON(env.J).ref }}", 0, Source{Ref: "github.event.pull_request.head.ref"})}},
		},
		{
			name: "one of the fields of an object in JSON",
			yaml: "env: {J: \"${{ toJSON(github.event.issue.*) }}\"}\n" + runStep("echo ${{ fromJSON(env.J)[1] }}"),
			want: want{expressions: []Expression{inline(7, "${{ fromJSON(env.J)[1] }}", 0, Source{Ref: "github.event.issue.*"})}},
		},
		{
			name: "a field of an item in JSON",
			yaml: "env: {J: \"${{ toJSON(github.event.commits[0]) }}\", K: \"${{ toJSON(github.event.issue.*) }}\"}\n" + runStep("echo ${{ fromJSON(env.J).message }} ${{ fromJSON(env.K)[5].login }}"),
			want: want{expressions: []Expression{
				inline(7, "${{ fromJSON(env.J).message }}", 0, Source{Ref: "github.event.commits.*.message"}),
				inline(7, "${{ fromJSON(env.K)[5].login }}", 0, Source{Ref: "github.event.issue.*.*.login"}),
			}},
		},
		{
			name: "the event, read from a heredoc",
			yaml: "jobs:\n  a:\n    steps:\n      - id: s\n        run: |\n          read -r -d '' E <<'A'\n          ${{ toJSON(github.event) }}\n          A\n          echo \"e=$E\" >> $GITHUB_OUTPUT\n      - run: echo ${{ steps.s.outputs.e }}\n",
			want: want{expressions: []Expression{inline(10, "${{ steps.s.outputs.e }}", 0, Source{Ref: "github.event", Transforms: InJSON})}},
		},
		{
			name: "what a command reads in the event",
			yaml: "jobs:\n  a:\n    steps:\n      - id: s\n        env: {E: \"${{ toJSON(github.event) }}\"}\n        run: |\n          read -r N < <(jq .number <<< \"$E\")\n          jq .number <<< '${{ toJSON(github.event) }}' | read -r N\n          echo \"n=$N\" >> $GITHUB_OUTPUT\n      - run: echo ${{ steps.s.outputs.n }}\n",
			want: want{expressions: []Expression{inline(10, "${{ steps.s.outputs.n }}", 0, Source{Ref: "github.event", Transforms: InJSON | Extracted})}},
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
