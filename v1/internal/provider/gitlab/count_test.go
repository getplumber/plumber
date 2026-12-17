package gitlab

import (
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCounterRoundTrip(t *testing.T) {
	t.Parallel()
	type want struct {
		count int64
	}
	tests := []struct {
		name  string
		calls int
		want  want
	}{
		{name: "none", want: want{count: 0}},
		{name: "every request", calls: 3, want: want{count: 3}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, _ := server(t, map[string]route{"/x": {anonymous: true}})
			var n atomic.Int64
			c := counter{rt: srv.Client().Transport, n: &n}
			for range tt.calls {
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/x", http.NoBody)
				require.NoError(t, err)
				resp, err := c.RoundTrip(req)
				require.NoError(t, err)
				require.NoError(t, resp.Body.Close())
			}
			assert.Equal(t, tt.want.count, n.Load())
		})
	}
}

func TestUnlimitedWait(t *testing.T) {
	t.Parallel()
	type want struct {
		error error
	}
	tests := []struct {
		name string
		want want
	}{
		{name: "never waits", want: want{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.error, unlimited{}.Wait(t.Context()))
		})
	}
}
