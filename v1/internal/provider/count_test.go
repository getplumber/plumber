package provider

import (
	"bytes"
	"net/http"
	"net/http/httptest"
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
			rt := r.Transport(srv.Client().Transport)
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
