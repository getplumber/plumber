package gitlab

import (
	"context"
	"fmt"
	"net/http"

	gitlab "gitlab.com/gitlab-org/api/client-go"
)

func (s *Session) Query(ctx context.Context, query, fullPath string, data any) error {
	resp := struct {
		gitlab.GenericGraphQLErrors

		Data any `json:"data"`
	}{Data: data}
	q := gitlab.GraphQLQuery{Query: query, Variables: map[string]any{"fullPath": fullPath}}
	if _, err := s.API.GraphQL.Do(q, &resp, gitlab.WithContext(ctx)); err != nil {
		return err
	}
	if len(resp.Errors) > 0 {
		return fmt.Errorf("GraphQL query refused: %s", resp.Errors[0].Message)
	}
	return nil
}

func Forbidden(err error) bool {
	return gitlab.HasStatusCode(err, http.StatusUnauthorized) || gitlab.HasStatusCode(err, http.StatusForbidden)
}
