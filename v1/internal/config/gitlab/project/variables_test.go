package project

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestVariables(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "protected", "masked"}, configtest.Keys[Variables]())
}
