package gitlab

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

func TestReaderPolicyProject(t *testing.T) {
	t.Parallel()
	const developer, reporter = `{"project_access": {"access_level": 30}}`, `{"project_access": {"access_level": 20}}`
	linked := route{body: `{"data": {"project": {"securityPolicyProject": {"id": "gid://gitlab/Project/42", "fullPath": "acme/policies"}}}}`}
	none := route{body: `{"data": {"project": {"securityPolicyProject": null}}}`}
	type want struct {
		project model.PolicyProject
		reason  string
	}
	tests := []struct {
		name        string
		permissions string
		route       route
		want        want
	}{
		{name: "linked, whatever the role", permissions: "null", route: linked, want: want{project: model.PolicyProject{ID: 42, Path: "acme/policies"}}},
		{name: "none for a Developer: nothing linked", permissions: developer, route: none},
		{
			name: "none for an administrator or a shared group: only GraphQL knows the right", permissions: "null",
			route: route{body: `{"data": {"project": {"userPermissions": {"pushCode": true}, "securityPolicyProject": null}}}`},
		},
		{name: "none below Developer: it says nothing", permissions: reporter, route: none, want: want{reason: "missing right"}},
		{name: "GitLab hides the project", permissions: developer, route: route{body: `{"data": {"project": null}}`}, want: want{reason: "missing right"}},
		{
			name: "a GitLab without the field", permissions: developer,
			route: route{body: `{"errors": [{"message": "Field 'securityPolicyProject' doesn't exist on type 'Project'"}]}`},
			want:  want{reason: "GraphQL query refused: Field 'securityPolicyProject' doesn't exist on type 'Project'"},
		},
		{
			name: "an ID of another shape", permissions: developer,
			route: route{body: `{"data": {"project": {"securityPolicyProject": {"id": "x", "fullPath": "p"}}}}`},
			want:  want{reason: `the ID of the security policy project isn't valid: "x"`},
		},
		{name: "a failed call", permissions: developer, route: route{status: http.StatusBadRequest, body: `{"errors": [{"message": "bad"}]}`}, want: want{reason: "call failed (400)"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, _ := server(t, withRoutes(map[string]route{
				projectPath: projectWith(tt.permissions),
				graphqlPath: tt.route,
			}))
			project, err := testReader(t, srv, &bytes.Buffer{}).policyProject(t.Context())
			got := want{project: project}
			if err != nil {
				got.reason = reason(err)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}
