package gitlab

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRateLimitRoundTrip(t *testing.T) {
	t.Parallel()
	type want struct {
		status int
		error  error
	}
	tests := []struct {
		name  string
		route route
		other bool
		want  want
	}{
		{name: "the limit of an hour", route: route{status: http.StatusTooManyRequests, header: resetHeader(time.Hour)}, want: want{error: ErrRateLimit}},
		{name: "the limit of a minute is left to the retries", route: route{status: http.StatusTooManyRequests, header: resetHeader(30 * time.Second)}, want: want{status: http.StatusTooManyRequests}},
		{name: "the limit of another host", route: route{status: http.StatusTooManyRequests, header: resetHeader(time.Hour)}, other: true, want: want{status: http.StatusTooManyRequests}},
		{name: "an answer", route: route{header: resetHeader(time.Hour)}, want: want{status: http.StatusOK}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.route.anonymous = true
			srv, _ := server(t, map[string]route{"/x": tt.route})
			l := rateLimit{base: http.DefaultTransport, url: srv.URL}
			if tt.other {
				l.url = "https://gitlab.com"
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/x", http.NoBody)
			require.NoError(t, err)
			resp, err := l.RoundTrip(req)
			require.ErrorIs(t, err, tt.want.error)
			if err == nil {
				assert.Equal(t, tt.want.status, resp.StatusCode)
				assert.NoError(t, resp.Body.Close())
			}
		})
	}
}

func resetHeader(d time.Duration) map[string]string {
	return map[string]string{"Ratelimit-Reset": strconv.FormatInt(time.Now().Add(d).Unix(), 10)}
}

func TestResetsAfter(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		header map[string]string
		want   bool
	}{
		{name: "later", header: resetHeader(time.Hour), want: true},
		{name: "sooner", header: resetHeader(30 * time.Second)},
		{name: "not said"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := http.Header{}
			for k, v := range tt.header {
				h.Set(k, v)
			}
			assert.Equal(t, tt.want, resetsAfter(h, time.Minute))
		})
	}
}
