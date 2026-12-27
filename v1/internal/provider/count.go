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

func (r *Requests) Transport(base http.RoundTripper) http.RoundTripper {
	return counter{base: base, requests: r}
}

type counter struct {
	base     http.RoundTripper
	requests *Requests
}

func (c counter) RoundTrip(req *http.Request) (*http.Response, error) {
	c.requests.sent.Add(1)
	return c.base.RoundTrip(req)
}
