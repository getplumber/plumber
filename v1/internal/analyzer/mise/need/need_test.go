package need

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/check"
)

func TestConfigs(t *testing.T) {
	t.Parallel()
	assert.Equal(t, check.Need{Name: "configs", Paths: model.ConfigPatterns, Offline: true}, Configs)
}
