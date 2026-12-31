package github

import (
	"errors"
	"fmt"
	"net/http"

	ghapi "github.com/cli/go-gh/v2/pkg/api"

	"github.com/getplumber/plumber/v1/internal/analyzer"
)

const missingRight = "missing right"

var errNoToken = errors.New("needs a token")

func reason(err error) string {
	if e, ok := errors.AsType[*ghapi.HTTPError](err); ok {
		switch {
		case e.StatusCode == http.StatusTooManyRequests || e.Headers.Get("X-Ratelimit-Remaining") == "0" || e.Headers.Get("Retry-After") != "":
			return "rate limit reached"
		case e.StatusCode == http.StatusForbidden:
			return missingRight
		}
		return fmt.Sprintf("call failed (%d)", e.StatusCode)
	}
	if e, ok := errors.AsType[*ghapi.GraphQLError](err); ok && len(e.Errors) > 0 {
		switch e.Errors[0].Type {
		case "NOT_FOUND":
			return "not found, or the token can't read it"
		case "FORBIDDEN":
			return missingRight
		case "RATE_LIMITED":
			return "rate limit reached"
		}
		return e.Errors[0].Message
	}
	return analyzer.Reason(err)
}
