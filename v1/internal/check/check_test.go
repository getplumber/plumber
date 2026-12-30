package check

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

type tagsConfig struct {
	Enabled bool
}

func (c *tagsConfig) IsEnabled() bool { return c.Enabled }

type document struct {
	Tags []string
}

func TestOptional(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		need Need
		want Need
	}{
		{name: "a required need", need: Need{Name: "a", Paths: []string{"/a"}, Offline: true}, want: Need{Name: "a", Paths: []string{"/a"}, Offline: true, Optional: true}},
		{name: "already optional", need: Need{Name: "b", Optional: true}, want: Need{Name: "b", Optional: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			before := tt.need
			assert.Equal(t, tt.want, Optional(tt.need))
			assert.Equal(t, before, tt.need)
		})
	}
}

func TestNew(t *testing.T) {
	t.Parallel()
	c := New("x", "a.b.x", &tagsConfig{Enabled: true}, func(doc *document) (any, error) { return doc.Tags, nil })
	assert.Equal(t, "x", c.Name)
	assert.Equal(t, "a.b.x", c.Policy)
	assert.Empty(t, c.Needs)
}

func TestCheckWithNeeds(t *testing.T) {
	t.Parallel()
	a, b := Need{Name: "a"}, Need{Name: "b", Optional: true}
	tests := []struct {
		name  string
		needs []Need
		want  []Need
	}{
		{name: "two needs", needs: []Need{a, b}, want: []Need{a, b}},
		{name: "no need"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := New("x", "p", &tagsConfig{}, func(*document) (any, error) { return struct{}{}, nil })
			assert.Equal(t, tt.want, c.WithNeeds(tt.needs...).Needs)
			assert.Empty(t, c.Needs)
		})
	}
}

func TestCheckWarnsOffline(t *testing.T) {
	t.Parallel()
	type want struct {
		notices []OfflineNotice
	}
	tests := []struct {
		name  string
		check func(Check) Check
		want  want
	}{
		{name: "a notice", check: func(c Check) Check { return c.WarnsOffline("the host isn't known") }, want: want{notices: []OfflineNotice{{Text: "the host isn't known"}}}},
		{
			name: "two notices, one a variable silences",
			check: func(c Check) Check {
				return c.WarnsOffline("the host isn't known").WarnsOffline("the branch isn't known", "CI_DEFAULT_BRANCH")
			},
			want: want{notices: []OfflineNotice{{Text: "the host isn't known"}, {Text: "the branch isn't known", Unless: []string{"CI_DEFAULT_BRANCH"}}}},
		},
		{name: "none", check: func(c Check) Check { return c }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := New("x", "p", &tagsConfig{}, func(*document) (any, error) { return struct{}{}, nil })
			got := tt.check(c)
			assert.Equal(t, tt.want.notices, got.OfflineNotices)
			assert.Empty(t, c.OfflineNotices)
		})
	}
}

func TestCheckInput(t *testing.T) {
	t.Parallel()
	type want struct {
		input any
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		doc  any
		want want
	}{
		{name: "the document of the check", doc: &document{Tags: []string{"latest"}}, want: want{input: []string{"latest"}, error: assert.NoError}},
		{name: "an empty document", doc: &document{}, want: want{input: []string(nil), error: assert.NoError}},
		{
			name: "the document of another analyzer",
			doc:  "workflows",
			want: want{error: func(t assert.TestingT, err error, _ ...any) bool {
				return assert.EqualError(t, err, "x reads a *check.document document, not a string")
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := New("x", "p", &tagsConfig{}, func(doc *document) (any, error) { return doc.Tags, nil })
			got, err := c.Input(tt.doc)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.input, got)
		})
	}
}
