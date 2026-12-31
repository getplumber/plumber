package gitlab

import (
	"context"
	"errors"
	"strings"
	"sync"

	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	providergitlab "github.com/getplumber/plumber/v1/internal/provider/gitlab"
)

const perPage = 100

func (r *reader) variables(ctx context.Context, project func() []*gitlab.ProjectVariable) map[string]model.Variable {
	groups := r.groups()
	lists := make([][]*gitlab.ProjectVariable, len(groups)+1)
	var wg sync.WaitGroup
	for i, g := range groups {
		wg.Go(func() {
			list, err := collect(func(p gitlab.PaginationOptionFunc) ([]*gitlab.GroupVariable, *gitlab.Response, error) {
				opt := &gitlab.ListGroupVariablesOptions{Page: 1, PerPage: perPage}
				return r.s.API.GroupVariables.ListVariables(g, opt, gitlab.WithContext(ctx), p)
			})
			r.notRead("group "+g, err)
			for _, v := range list {
				lists[i] = append(lists[i], (*gitlab.ProjectVariable)(v))
			}
		})
	}
	wg.Go(func() { lists[len(groups)] = project() })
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

func collect[T any](list func(gitlab.PaginationOptionFunc) ([]T, *gitlab.Response, error)) ([]T, error) {
	var out []T
	for v, err := range gitlab.Scan2(list) {
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func (r *reader) notRead(owner string, err error) {
	if err != nil && !errors.Is(err, gitlab.ErrNotFound) && !providergitlab.Forbidden(err) {
		r.log.Debug().Msgf("%s: CI/CD variables not read: %v", owner, err)
		r.degraded.NotRead("the CI/CD variables of "+owner, reason(err))
	}
}

func (r *reader) projectVariables(ctx context.Context) ([]*gitlab.ProjectVariable, error) {
	if r.s.Anonymous {
		r.degraded.NotRead("the CI/CD variables of project "+r.s.Path, reason(errNoToken))
		return nil, errNoToken
	}
	if level := r.access(); level != gitlab.NoPermissions && level < gitlab.MaintainerPermissions {
		return nil, errMissingRight
	}
	list, err := collect(func(p gitlab.PaginationOptionFunc) ([]*gitlab.ProjectVariable, *gitlab.Response, error) {
		opt := &gitlab.ListProjectVariablesOptions{Page: 1, PerPage: perPage}
		return r.s.API.ProjectVariables.ListVariables(r.s.Project.ID, opt, gitlab.WithContext(ctx), p)
	})
	r.notRead("project "+r.s.Path, err)
	return list, err
}

func settingsVariables(list []*gitlab.ProjectVariable) []model.SettingsVariable {
	out := make([]model.SettingsVariable, 0, len(list))
	for _, v := range list {
		out = append(out, model.SettingsVariable{
			Name: v.Key, Type: string(v.VariableType), Environment: v.EnvironmentScope, Protected: v.Protected, Masked: v.Masked,
		})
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
