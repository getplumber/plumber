package document

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDocumentProblems(t *testing.T) {
	t.Parallel()
	assert.Empty(t, (&Document{Unread: []UnreadFile{{Path: "mise.toml", Err: assert.AnError}}}).Problems())
}
