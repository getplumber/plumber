package gitlab

import (
	"errors"
	"fmt"

	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/v1/internal/analyzer"
)

type missingRightError string

const (
	errMissingRight        missingRightError = "the token needs the Maintainer role"
	errHiddenSettings      missingRightError = "GitLab doesn't show the project's merge settings to this token"
	errHiddenPolicyProject missingRightError = "GitLab doesn't show the project's security policy project to this token"
)

func (m missingRightError) Error() string {
	return string(m)
}

func reason(err error) string {
	if graphql, ok := errors.AsType[*gitlab.GraphQLResponseError](err); ok {
		err = graphql.Err
	}
	if _, ok := errors.AsType[missingRightError](err); ok || isForbidden(err) {
		return "missing right"
	}
	if resp, ok := errors.AsType[*gitlab.ErrorResponse](err); ok && resp.Response != nil {
		return fmt.Sprintf("call failed (%d)", resp.Response.StatusCode)
	}
	return analyzer.Reason(err)
}
