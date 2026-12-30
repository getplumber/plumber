package exitcode

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestErrorError(t *testing.T) {
	t.Parallel()
	type want struct {
		text string
	}
	tests := []struct {
		name string
		err  *Error
		want want
	}{
		{name: "below the minimum", err: &Error{Code: BelowMinimum}, want: want{text: "exit code 1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.text, tt.err.Error())
		})
	}
}
