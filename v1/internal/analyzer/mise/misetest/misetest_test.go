package misetest

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config/control"
)

func TestConfig(t *testing.T) {
	t.Parallel()
	got := Config("a/mise.ci.toml", model.Tool{Name: "node"})
	assert.Equal(t, "a/mise.ci.toml", got.Plumber.Path)
	assert.Equal(t, "a", got.Location.Project)
	assert.Equal(t, document.Lockfile{Path: "mise.ci.lock", Known: true}, got.Lockfile)
	assert.Equal(t, []model.Tool{{Name: "node"}}, got.Tools)
	assert.False(t, got.Unread)
}

func TestUnread(t *testing.T) {
	t.Parallel()
	assert.True(t, Unread("mise.toml").Unread)
}

func TestInput(t *testing.T) {
	t.Parallel()
	ck := check.New("x", "", control.Toggle{}, func(doc *document.Document) (any, error) {
		return map[string]int{"configs": len(doc.Configs)}, nil
	})
	Input(t, ck, &document.Document{Configs: []*document.Config{Config("mise.toml")}}, `{"configs": 1}`)
}
