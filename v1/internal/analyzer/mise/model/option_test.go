package model

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/tomldoc"
)

func TestSplitOptions(t *testing.T) {
	t.Parallel()
	type want struct {
		bare    string
		options []Option
	}
	tests := []struct {
		name string
		want want
	}{
		{name: "github:a/b", want: want{bare: "github:a/b"}},
		{name: "github:a/b[exe=b", want: want{bare: "github:a/b[exe=b"}},
		{name: "a[]", want: want{bare: "a"}},
		{
			name: "a[exe=b, api_url = https://a.io/v3,url='u']",
			want: want{bare: "a", options: []Option{
				{Path: []string{"api_url"}, Value: "https://a.io/v3", Line: 3}, {Path: []string{"exe"}, Value: "b", Line: 3}, {Path: []string{"url"}, Value: "u", Line: 3},
			}},
		},
		{name: "a[b,url=u,v]", want: want{bare: "a", options: []Option{{Path: []string{"url"}, Value: "u,v", Line: 3}}}},
		{
			name: `a[platforms={linux-x64={url="u"}},indexes=[{url="i"}]]`,
			want: want{bare: "a", options: []Option{
				{Path: []string{"indexes", "url"}, Value: "i", Line: 3}, {Path: []string{"platforms", "linux-x64", "url"}, Value: "u", Line: 3},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			bare, options := SplitOptions(tt.name, 3)
			assert.Equal(t, tt.want, want{bare: bare, options: options})
		})
	}
}

func TestReadOptions(t *testing.T) {
	t.Parallel()
	doc, err := tomldoc.Parse([]byte(`url = "u"
size = 1
indexes = [{ name = "x" }, 1,
  { url = "i" }]
install_env = { PIP_INDEX_URL = "p",
  CFLAGS = "c" }
platforms.linux-x64 = { url = "l" }
"platforms.macos-arm64" = { url = "m" }
a.b.c.d.e.f.g.h = "eight"
a.b.c.d.e.f.g.i.j = "nine"
`))
	require.NoError(t, err)
	var got []string
	for _, o := range readOptions(doc.Values, doc.Line) {
		got = append(got, strings.Join(o.Path, "/")+" = "+o.Value)
	}
	assert.Equal(t, []string{
		"a/b/c/d/e/f/g/h = eight", "indexes/name = x", "indexes/url = i", "install_env/CFLAGS = c", "install_env/PIP_INDEX_URL = p",
		"platforms/linux-x64/url = l", "platforms.macos-arm64/url = m", "url = u",
	}, got)
	assert.Equal(t, 4, readOptions(doc.Values, doc.Line)[2].Line)
}
