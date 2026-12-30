// Package misetest holds what the tests of the mise checks share.
package misetest

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/check"
)

func Config(path string, tools ...model.Tool) *document.Config {
	location, _ := model.Locate(path)
	return &document.Config{
		Config:   &model.Config{Plumber: model.ConfigFacts{Path: path}, Tools: tools},
		Location: location,
		Lockfile: document.Lockfile{Path: location.LockfileName(), Known: true},
	}
}

func Unread(path string) *document.Config {
	c := Config(path)
	c.Unread = true
	return c
}

func Input(t *testing.T, c check.Check, doc *document.Document, want string) {
	t.Helper()
	input, err := c.Input(doc)
	require.NoError(t, err)
	got, err := json.Marshal(input)
	require.NoError(t, err)
	assert.JSONEq(t, want, string(got))
}
