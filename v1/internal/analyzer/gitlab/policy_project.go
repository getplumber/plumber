package gitlab

import (
	"context"
	"fmt"
	"path"
	"strconv"

	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

const policyProjectQuery = `query($fullPath: ID!) {
  project(fullPath: $fullPath) { userPermissions { pushCode } securityPolicyProject { id fullPath } }
}`

func (r *reader) policyProject(ctx context.Context) (model.PolicyProject, error) {
	var data struct {
		Project *struct {
			Permissions struct {
				PushCode bool `json:"pushCode"`
			} `json:"userPermissions"`
			Policy *struct {
				ID       string `json:"id"`
				FullPath string `json:"fullPath"`
			} `json:"securityPolicyProject"`
		} `json:"project"`
	}
	if err := r.graphql(ctx, policyProjectQuery, r.s.Project.PathWithNamespace, &data); err != nil {
		return model.PolicyProject{}, err
	}
	project := data.Project
	switch {
	case project == nil, project.Policy == nil && !project.Permissions.PushCode && r.access() < gitlab.DeveloperPermissions:
		return model.PolicyProject{}, errHiddenPolicyProject
	case project.Policy == nil:
		return model.PolicyProject{}, nil
	}
	id, err := strconv.ParseInt(path.Base(project.Policy.ID), 10, 64)
	if err != nil {
		return model.PolicyProject{}, fmt.Errorf("the ID of the security policy project isn't valid: %q", project.Policy.ID)
	}
	return model.PolicyProject{ID: id, Path: project.Policy.FullPath}, nil
}
