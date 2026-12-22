package gitlab

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"

	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

const perPage = 100

func (r *reader) variables(ctx context.Context) map[string]model.Variable {
	groups := r.groups()
	lists := make([][]*gitlab.ProjectVariable, len(groups)+1)
	var wg sync.WaitGroup
	for i, g := range groups {
		wg.Go(func() {
			for _, v := range r.collect("group "+g, func(p gitlab.PaginationOptionFunc) ([]*gitlab.GroupVariable, *gitlab.Response, error) {
				opt := &gitlab.ListGroupVariablesOptions{Page: 1, PerPage: perPage}
				return r.s.API.GroupVariables.ListVariables(g, opt, gitlab.WithContext(ctx), p)
			}) {
				lists[i] = append(lists[i], (*gitlab.ProjectVariable)(v))
			}
		})
	}
	if r.access() >= gitlab.MaintainerPermissions {
		wg.Go(func() {
			lists[len(groups)] = r.collect("project "+r.s.Path, func(p gitlab.PaginationOptionFunc) ([]*gitlab.ProjectVariable, *gitlab.Response, error) {
				opt := &gitlab.ListProjectVariablesOptions{Page: 1, PerPage: perPage}
				return r.s.API.ProjectVariables.ListVariables(r.s.Project.ID, opt, gitlab.WithContext(ctx), p)
			})
		})
	}
	wg.Wait()
	out := map[string]model.Variable{}
	for _, list := range lists {
		for _, v := range list {
			if usable(v) {
				out[v.Key] = model.Variable{Value: v.Value, Raw: v.Raw}
			}
		}
	}
	return out
}

func (r *reader) collect[T any](owner string, list func(gitlab.PaginationOptionFunc) ([]T, *gitlab.Response, error)) []T {
	var out []T
	for v, err := range gitlab.Scan2(list) {
		if err != nil {
			if !errors.Is(err, gitlab.ErrNotFound) && !isForbidden(err) {
				r.log.Debug().Msgf("%s: CI/CD variables not read: %v", owner, err)
			}
			break
		}
		out = append(out, v)
	}
	return out
}

func usable(v *gitlab.ProjectVariable) bool {
	return v.Value != "" && v.VariableType != gitlab.FileVariableType && v.EnvironmentScope == "*" && !v.Protected && !v.Masked && !v.Hidden
}

func (r *reader) access() gitlab.AccessLevelValue {
	perms := r.s.Project.Permissions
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

func (r *reader) groups() []string {
	ns := r.s.Project.Namespace
	perms := r.s.Project.Permissions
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

func isForbidden(err error) bool {
	return gitlab.HasStatusCode(err, http.StatusUnauthorized) || gitlab.HasStatusCode(err, http.StatusForbidden)
}
