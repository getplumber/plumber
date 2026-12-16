package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNames(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "github", GitHub)
	assert.Equal(t, "gitlab", GitLab)
}
