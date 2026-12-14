package config

import (
	"testing"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAddConfigFlag(t *testing.T) {
	t.Parallel()
	type want struct {
		path string
	}
	tests := []struct {
		name string
		args []string
		want want
	}{
		{name: "not given", args: nil, want: want{path: ""}},
		{name: "short", args: []string{"-c", "a.yaml"}, want: want{path: "a.yaml"}},
		{name: "long", args: []string{"--config=b.yaml"}, want: want{path: "b.yaml"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var path string
			fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
			AddConfigFlag(fs, &path)
			require.NoError(t, fs.Parse(tt.args))
			assert.Equal(t, tt.want.path, path)
		})
	}
}
