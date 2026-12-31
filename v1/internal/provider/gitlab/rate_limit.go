package gitlab

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const maxWait = time.Minute

var ErrRateLimit = errors.New("GitLab's rate limit for requests without a token is reached: export GITLAB_TOKEN")

type rateLimit struct {
	base http.RoundTripper
	url  string
}

func (l rateLimit) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := l.base.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusTooManyRequests || !strings.HasPrefix(req.URL.String(), l.url+"/") || !resetsAfter(resp.Header, maxWait) {
		return resp, err
	}
	return nil, errors.Join(ErrRateLimit, resp.Body.Close())
}

func resetsAfter(h http.Header, wait time.Duration) bool {
	reset, err := strconv.ParseInt(h.Get("Ratelimit-Reset"), 10, 64)
	return err == nil && time.Until(time.Unix(reset, 0)) > wait
}
