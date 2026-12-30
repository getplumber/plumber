package capability

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCalls(t *testing.T) {
	t.Parallel()
	type want struct {
		calls  []string
		parsed bool
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "nothing", text: "# make\nA=1\n", want: want{parsed: true}},
		{name: "several on a line", text: "cd pr && npm ci; A=1 make | tee log", want: want{calls: []string{"cd pr", "npm ci", "make", "tee log"}, parsed: true}},
		{name: "in a condition", text: "if [ -f x ]; then npm ci; fi", want: want{calls: []string{"[ -f x ]", "npm ci"}, parsed: true}},
		{name: "in a substitution", text: "OUT=$(node pr/x.js)", want: want{calls: []string{"node pr/x.js"}, parsed: true}},
		{name: "quoted text", text: `echo "All done (make test passed)"`, want: want{calls: []string{"echo All done (make test passed)"}, parsed: true}},
		{name: "a script in a script", text: `bash -c "npm ci"`, want: want{calls: []string{"bash -c npm ci", "npm ci"}, parsed: true}},
		{name: "the input of a shell", text: "bash <<EOF\nmake\nEOF\n", want: want{calls: []string{"bash", "make"}, parsed: true}},
		{name: "the input of a shell with options", text: "sudo bash -e <<'EOF'\nmake\nEOF\n", want: want{calls: []string{"sudo bash -e", "make"}, parsed: true}},
		{name: "the input of a remote shell", text: "ssh host bash <<EOF\nmake\nEOF\n", want: want{calls: []string{"ssh host bash"}, parsed: true}},
		{name: "the input of another program", text: "cat <<EOF\nmake\nEOF\n", want: want{calls: []string{"cat"}, parsed: true}},
		{name: "Windows lines", text: "make\r\n", want: want{calls: []string{"make"}, parsed: true}},
		{name: "another language", text: "if (Test-Path x) {"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			calls, parsed := Calls(tt.text)
			assert.Equal(t, tt.want, want{calls: calls, parsed: parsed})
		})
	}
}
