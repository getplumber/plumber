package gitlab

import (
	"context"
	"fmt"

	gitlab "gitlab.com/gitlab-org/api/client-go"
)

func (r *reader) graphql(ctx context.Context, query, fullPath string, data any) error {
	resp := struct {
		gitlab.GenericGraphQLErrors

		Data any `json:"data"`
	}{Data: data}
	q := gitlab.GraphQLQuery{Query: query, Variables: map[string]any{"fullPath": fullPath}}
	if _, err := r.s.API.GraphQL.Do(q, &resp, gitlab.WithContext(ctx)); err != nil {
		return err
	}
	if len(resp.Errors) > 0 {
		return fmt.Errorf("GraphQL query refused: %s", resp.Errors[0].Message)
	}
	return nil
}
