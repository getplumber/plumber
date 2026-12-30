package provider

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRequestsTransport(t *testing.T) {
	t.Parallel()
	type want struct {
		sent int64
	}
	tests := []struct {
		name  string
		calls int
		want  want
	}{
		{name: "none", want: want{sent: 0}},
		{name: "every request", calls: 3, want: want{sent: 3}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.NotFoundHandler())
			t.Cleanup(srv.Close)
			var r Requests
			rt := r.Transport(zerolog.Nop(), srv.Client().Transport)
			for range tt.calls {
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
				require.NoError(t, err)
				resp, err := rt.RoundTrip(req)
				require.NoError(t, err)
				require.NoError(t, resp.Body.Close())
			}
			assert.Equal(t, tt.want.sent, r.Sent())
		})
	}
}

func TestRequestsLog(t *testing.T) {
	t.Parallel()
	type want struct {
		log string
	}
	tests := []struct {
		name string
		sent int64
		want want
	}{
		{name: "no request", want: want{log: "github.com/o/r: 0 API requests sent"}},
		{name: "some requests", sent: 2, want: want{log: "github.com/o/r: 2 API requests sent"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			var r Requests
			r.sent.Store(tt.sent)
			r.Log(zerolog.New(&logs), "github.com/o/r")
			assert.JSONEq(t, `{"level":"debug","message":"`+tt.want.log+`"}`, logs.String())
		})
	}
}

type answer struct {
	resp *http.Response
	err  error
}

func (a answer) RoundTrip(*http.Request) (*http.Response, error) {
	return a.resp, a.err
}

func TestCounterRoundTrip(t *testing.T) {
	t.Parallel()
	status := func(code int, header http.Header) answer {
		return answer{resp: &http.Response{StatusCode: code, Header: header, Body: http.NoBody}}
	}
	tests := []struct {
		name   string
		answer answer
		want   string
	}{
		{name: "an answer", answer: status(http.StatusOK, nil)},
		{name: "a missing right", answer: status(http.StatusForbidden, http.Header{"X-Ratelimit-Remaining": {"12"}})},
		{name: "too many requests", answer: status(http.StatusTooManyRequests, http.Header{"Retry-After": {"7"}}), want: `{"level":"debug","retry_after":"7","message":"GET /api/x: answered 429"}`},
		{name: "the hourly limit of GitHub", answer: status(http.StatusForbidden, http.Header{"X-Ratelimit-Remaining": {"0"}}), want: `{"level":"debug","retry_after":"","message":"GET /api/x: answered 403"}`},
		{name: "a server error", answer: status(http.StatusBadGateway, nil), want: `{"level":"debug","retry_after":"","message":"GET /api/x: answered 502"}`},
		{name: "no answer", answer: answer{err: errors.New("reset")}, want: `{"level":"debug","error":"reset","message":"GET /api/x: no answer"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/api/x?private=1", http.NoBody)
			require.NoError(t, err)
			resp, err := new(Requests).Transport(zerolog.New(&logs), tt.answer).RoundTrip(req)
			if resp != nil {
				require.NoError(t, resp.Body.Close())
			}
			assert.Equal(t, tt.answer.err, err)
			assert.Equal(t, tt.want, strings.TrimSpace(logs.String()))
		})
	}
}
