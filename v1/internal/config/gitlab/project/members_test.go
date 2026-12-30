package project

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestMembers(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "quota"}, configtest.Keys[Members]())
}
