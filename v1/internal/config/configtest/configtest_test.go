package configtest

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

type toggle struct {
	Enabled bool `json:"enabled"`
	Strict  bool `json:"strict"`
}

type section struct {
	Tags    toggle  `json:"tags"`
	Sources *toggle `json:"sources"`
	Unset   *toggle `json:"unset"`
	hidden  toggle
}

func TestEnableAll(t *testing.T) {
	t.Parallel()
	got := EnableAll(&section{Sources: &toggle{}})
	assert.Equal(t, &section{Tags: toggle{Enabled: true}, Sources: &toggle{Enabled: true}, hidden: toggle{}}, got)
}

func TestDisable(t *testing.T) {
	t.Parallel()
	tests := []struct {
		path string
		want string
	}{
		{path: "ci", want: `{"ci": {"enabled": false}}`},
		{path: "ci.image.tags", want: `{"ci": {"image": {"tags": {"enabled": false}}}}`},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, Disable(tt.path))
		})
	}
}

func TestKeys(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"tags", "sources", "unset"}, Keys[section]())
}
