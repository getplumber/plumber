package gitlab

import (
	"errors"
	"fmt"
	"io/fs"

	gitlab "gitlab.com/gitlab-org/api/client-go"
)

var (
	errMissingRight   = errors.New("the token needs the Maintainer role")
	errHiddenSettings = errors.New("GitLab doesn't show the project's merge settings to this token")
)

func reason(err error) string {
	if graphql, ok := errors.AsType[*gitlab.GraphQLResponseError](err); ok {
		err = graphql.Err
	}
	if errors.Is(err, errMissingRight) || errors.Is(err, errHiddenSettings) || isForbidden(err) {
		return "missing right"
	}
	if resp, ok := errors.AsType[*gitlab.ErrorResponse](err); ok && resp.Response != nil {
		return fmt.Sprintf("call failed (%d)", resp.Response.StatusCode)
	}
	if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
		return pathErr.Err.Error()
	}
	return err.Error()
}
