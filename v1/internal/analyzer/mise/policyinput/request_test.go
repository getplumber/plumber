package policyinput

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
)

func TestRequestOf(t *testing.T) {
	t.Parallel()
	assert.Equal(t, Request{Name: "node", Request: "prefix:20", Line: 2}, RequestOf(model.Tool{Name: "node", Prefix: "20", Plumber: model.ToolFacts{Line: 2}}))
	assert.Equal(t, Request{Name: "go", Request: "1.25", Unquoted: true, Line: 3}, RequestOf(model.Tool{Name: "go", Version: "1.25", Plumber: model.ToolFacts{Unquoted: true, Line: 3}}))
}
