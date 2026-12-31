package github

import (
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	providergithub "github.com/getplumber/plumber/v1/internal/provider/github"
)

type pagedAPI struct{ pages int }

func (p pagedAPI) RoundTrip(req *http.Request) (*http.Response, error) {
	h := http.Header{"Content-Type": {"application/json"}}
	page, err := strconv.Atoi(req.URL.Query().Get("after"))
	if err != nil {
		page = 1
	}
	body := "[" + strconv.Itoa(page) + "]"
	switch {
	case req.URL.Path != "/list":
		body = `{"sha": "abc"}`
	case page < p.pages:
		h.Set("Link", `<https://api.github.com/list?after=`+strconv.Itoa(page+1)+`>; rel="next"`)
	}
	return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

func TestReadPages(t *testing.T) {
	t.Parallel()
	type want struct {
		items []int
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name  string
		pages int
		want  want
	}{
		{name: "one page", pages: 1, want: want{items: []int{1}, error: assert.NoError}},
		{name: "each next link is followed", pages: 3, want: want{items: []int{1, 2, 3}, error: assert.NoError}},
		{name: "too many", pages: maxRESTPages + 1, want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client, err := providergithub.New(zerolog.Nop(), "github.com", "o/r", "")
			require.NoError(t, err)
			client.Token, client.Transport = "t", pagedAPI{pages: tt.pages}
			s, err := client.Session(t.Context())
			require.NoError(t, err)
			items, err := readPages[int](t.Context(), s, "list")
			tt.want.error(t, err)
			assert.Equal(t, tt.want.items, items)
		})
	}
}
