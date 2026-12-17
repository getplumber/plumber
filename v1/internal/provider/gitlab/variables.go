package gitlab

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"

	gitlab "gitlab.com/gitlab-org/api/client-go"
)

type Variable struct {
	Value string
	Raw   bool
}

type variable = gitlab.ProjectVariable

func (s *session) variables(ctx context.Context, c *Client) map[string]Variable {
	groups := s.groups()
	lists := make([][]variable, len(groups)+1)
	var wg sync.WaitGroup
	for i, g := range groups {
		wg.Go(func() { lists[i] = c.readVariables(ctx, "group "+g, groupVariables(ctx, s.gl, g)) })
	}
	if s.access() >= gitlab.MaintainerPermissions {
		wg.Go(func() {
			lists[len(groups)] = c.readVariables(ctx, "project "+c.path, projectVariables(ctx, s.gl, s.project.ID))
		})
	}
	wg.Wait()
	out := map[string]Variable{}
	for _, list := range lists {
		for _, v := range list {
			if usable(v) {
				out[v.Key] = Variable{Value: v.Value, Raw: v.Raw}
			}
		}
	}
	return out
}

func usable(v variable) bool {
	return v.Value != "" && v.VariableType != gitlab.FileVariableType && v.EnvironmentScope == "*" && !v.Protected && !v.Masked && !v.Hidden
}

func (s *session) access() gitlab.AccessLevelValue {
	perms := s.project.Permissions
	if perms == nil {
		return gitlab.NoPermissions
	}
	var level gitlab.AccessLevelValue
	if perms.ProjectAccess != nil {
		level = perms.ProjectAccess.AccessLevel
	}
	if perms.GroupAccess != nil {
		level = max(level, perms.GroupAccess.AccessLevel)
	}
	return level
}

func (s *session) groups() []string {
	ns := s.project.Namespace
	perms := s.project.Permissions
	if ns == nil || ns.Kind != "group" || perms == nil || perms.GroupAccess == nil || perms.GroupAccess.AccessLevel < gitlab.MaintainerPermissions {
		return nil
	}
	var out []string
	parts := strings.Split(ns.FullPath, "/")
	for i := range parts {
		out = append(out, strings.Join(parts[:i+1], "/"))
	}
	return out
}

type pager func(page int64) ([]variable, int64, error)

func (c *Client) readVariables(ctx context.Context, owner string, next pager) []variable {
	var out []variable
	for page := int64(1); page != 0 && ctx.Err() == nil; {
		list, more, err := next(page)
		if err != nil {
			if !errors.Is(err, gitlab.ErrNotFound) && !isForbidden(err) {
				c.log.Debug().Msgf("%s: CI/CD variables not read: %v", owner, err)
			}
			return out
		}
		out = append(out, list...)
		page = more
	}
	return out
}

func isForbidden(err error) bool {
	resp, ok := errors.AsType[*gitlab.ErrorResponse](err)
	return ok && resp.Response != nil && slices.Contains([]int{401, 403}, resp.Response.StatusCode)
}

func projectVariables(ctx context.Context, gl *gitlab.Client, id int64) pager {
	return func(page int64) ([]variable, int64, error) {
		opt := &gitlab.ListProjectVariablesOptions{Page: page, PerPage: 100}
		list, resp, err := gl.ProjectVariables.ListVariables(id, opt, gitlab.WithContext(ctx))
		if err != nil {
			return nil, 0, err
		}
		out := make([]variable, 0, len(list))
		for _, v := range list {
			out = append(out, *v)
		}
		return out, resp.NextPage, nil
	}
}

func groupVariables(ctx context.Context, gl *gitlab.Client, group string) pager {
	return func(page int64) ([]variable, int64, error) {
		opt := &gitlab.ListGroupVariablesOptions{Page: page, PerPage: 100}
		list, resp, err := gl.GroupVariables.ListVariables(group, opt, gitlab.WithContext(ctx))
		if err != nil {
			return nil, 0, err
		}
		out := make([]variable, 0, len(list))
		for _, v := range list {
			out = append(out, variable(*v))
		}
		return out, resp.NextPage, nil
	}
}
