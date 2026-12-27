package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseConfig(t *testing.T) {
	t.Parallel()
	type want struct {
		config *Config
		error  string
	}
	tests := []struct {
		name string
		data string
		want want
	}{
		{name: "empty", want: want{config: &Config{Path: "mise.toml"}}},
		{name: "tools", data: "[tools]\nnode = \"24\"\n", want: want{config: &Config{Path: "mise.toml"}}},
		{name: "a byte order mark", data: "\ufeff[tools]\n", want: want{config: &Config{Path: "mise.toml"}}},
		{name: "not TOML", data: "[tools]\nnode = \n", want: want{error: "line 2: toml: "}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseConfig("mise.toml", []byte(tt.data))
			assert.Equal(t, tt.want.config, got)
			if tt.want.error == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tt.want.error)
		})
	}
}

func TestSyntaxError(t *testing.T) {
	t.Parallel()
	assert.Equal(t, assert.AnError, syntaxError(assert.AnError))
}
