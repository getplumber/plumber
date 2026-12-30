package provider

import (
	"net/http"
	"sync/atomic"

	"github.com/rs/zerolog"
)

type Requests struct {
	sent atomic.Int64
}

func (r *Requests) Sent() int64 {
	return r.sent.Load()
}

func (r *Requests) Log(log zerolog.Logger, target string) {
	log.Debug().Msgf("%s: %d API requests sent", target, r.Sent())
}

func (r *Requests) Transport(log zerolog.Logger, base http.RoundTripper) http.RoundTripper {
	return counter{log: log, base: base, requests: r}
}

type counter struct {
	log      zerolog.Logger
	base     http.RoundTripper
	requests *Requests
}

func (c counter) RoundTrip(req *http.Request) (*http.Response, error) {
	c.requests.sent.Add(1)
	resp, err := c.base.RoundTrip(req)
	switch {
	case err != nil:
		c.log.Debug().Err(err).Msgf("%s %s: no answer", req.Method, req.URL.Path)
	case throttled(resp) || resp.StatusCode >= http.StatusInternalServerError:
		c.log.Debug().Str("retry_after", resp.Header.Get("Retry-After")).Msgf("%s %s: answered %d", req.Method, req.URL.Path, resp.StatusCode)
	}
	return resp, err
}

func throttled(resp *http.Response) bool {
	limited := resp.Header.Get("Retry-After") != "" || resp.Header.Get("X-Ratelimit-Remaining") == "0"
	return resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusForbidden && limited
}
