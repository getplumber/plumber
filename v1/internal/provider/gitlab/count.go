package gitlab

import (
	"context"
	"net/http"
	"sync/atomic"
)

type unlimited struct{}

func (unlimited) Wait(context.Context) error { return nil }

type counter struct {
	rt http.RoundTripper
	n  *atomic.Int64
}

func (c counter) RoundTrip(req *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return c.rt.RoundTrip(req)
}
