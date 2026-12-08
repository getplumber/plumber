package output

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPlumberErrorError(t *testing.T) {
	t.Parallel()
	type want struct {
		text string
	}
	tests := []struct {
		name string
		err  *PlumberError
		want want
	}{
		{name: "issues found", err: &PlumberError{Code: IssuesFound}, want: want{text: "exit code 1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.text, tt.err.Error())
		})
	}
}
