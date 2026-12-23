package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSecrets(t *testing.T) {
	t.Parallel()
	type want struct {
		secrets *Secrets
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "none"},
		{name: "every secret", yaml: "inherit\n", want: want{secrets: &Secrets{Inherit: Scalar{Value: "inherit", Line: 1}}}},
		{name: "by name", yaml: "A: a\nB: b\n", want: want{secrets: &Secrets{Named: map[string]Scalar{"A": {Value: "a", Line: 1}, "B": {Value: "b", Line: 2}}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.secrets, secrets(node(t, tt.yaml)))
		})
	}
}
