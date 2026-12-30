package services

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

func TestDockerInDocker(t *testing.T) {
	t.Parallel()
	ck := DockerInDocker(setting.DockerInDocker{DetectInsecureDaemon: true})
	assert.Equal(t, "docker_in_docker", ck.Name)
	assert.Equal(t, "github.workflow.services.docker_in_docker", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports}, ck.Needs)
	got, err := ck.Input(&document.Document{})
	require.NoError(t, err)
	assert.Equal(t, dockerInDockerInput{Jobs: []serviceJob{}, Config: dockerInDockerSettings{DetectInsecureDaemon: true}}, got)
}

func scalar(line int, name, value string) map[string]model.Scalar {
	return map[string]model.Scalar{name: {Value: value, Line: line}}
}

func TestServiceJobs(t *testing.T) {
	t.Parallel()
	type want struct {
		jobs []serviceJob
	}
	tests := []struct {
		name string
		job  model.Job
		want want
	}{
		{name: "no service", job: model.Job{ID: "build"}, want: want{jobs: []serviceJob{}}},
		{name: "too much text", job: model.Job{ID: strings.Repeat("a", document.MaxFileText), Services: []model.Container{{Image: "a"}}}, want: want{jobs: []serviceJob{}}},
		{
			name: "a service and the client's host",
			job:  model.Job{ID: "build", Services: []model.Container{{Image: "redis:7", Plumber: model.ContainerFacts{Line: 7}}}, Env: scalar(9, "DOCKER_HOST", "tcp://docker:2375")},
			want: want{jobs: []serviceJob{{
				Name: "build", File: "ci.yml",
				Services:   []service{{Line: 7, Ref: "redis:7", Name: "redis", Tag: "7", TLSCertDir: []writtenVariable{}}},
				DockerHost: []writtenVariable{{Line: 9, Value: "tcp://docker:2375"}},
			}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := &document.Document{Workflows: []*model.Workflow{{Plumber: model.File{Path: "ci.yml"}, Jobs: []model.Job{tt.job}}}, Degraded: &analyzer.Degraded{}}
			assert.Equal(t, tt.want.jobs, serviceJobs(doc))
		})
	}
}

func TestServices(t *testing.T) {
	t.Parallel()
	type want struct {
		services []service
	}
	tests := []struct {
		name  string
		spent int
		want  want
	}{
		{name: "each image of the matrix, with its own TLS directory", want: want{services: []service{
			{Line: 5, Ref: "Docker:27-dind", Name: "docker", Tag: "27-dind", TLSCertDir: []writtenVariable{{Line: 6}}},
			{Line: 5, Ref: "Docker:28-dind", Name: "docker", Tag: "28-dind", TLSCertDir: []writtenVariable{{Line: 6}}},
		}}},
		{name: "too much text", spent: document.MaxFileText, want: want{services: []service{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			job := model.Job{Services: []model.Container{{
				Image: "Docker:${{ matrix.v }}", Plumber: model.ContainerFacts{Line: 5, Resolved: []string{"Docker:27-dind", "Docker:28-dind"}}, Env: scalar(6, "DOCKER_TLS_CERTDIR", ""),
			}}}
			assert.Equal(t, tt.want.services, services(job, "ci.yml", document.Budget{"ci.yml": tt.spent}))
		})
	}
}

func TestSettings(t *testing.T) {
	t.Parallel()
	type want struct {
		settings []writtenVariable
	}
	tests := []struct {
		name     string
		variable string
		spent    int
		want     want
	}{
		{name: "set twice", variable: "DOCKER_HOST", want: want{settings: []writtenVariable{{Line: 3, Value: "a"}, {Line: 4, Value: "b"}}}},
		{name: "not set", variable: "DOCKER_TLS_CERTDIR", want: want{settings: []writtenVariable{}}},
		{name: "too much text", variable: "DOCKER_HOST", spent: document.MaxFileText, want: want{settings: []writtenVariable{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := settings(tt.variable, "ci.yml", document.Budget{"ci.yml": tt.spent}, scalar(3, "DOCKER_HOST", "a"), nil, scalar(4, "DOCKER_HOST", "b"))
			assert.Equal(t, tt.want.settings, got)
		})
	}
}

func TestClientEnvironments(t *testing.T) {
	t.Parallel()
	named := func(name string) map[string]model.Scalar { return scalar(1, name, "") }
	type want struct {
		envs []map[string]model.Scalar
	}
	tests := []struct {
		name string
		job  model.Job
		want want
	}{
		{name: "the job and the workflow", job: model.Job{Env: named("job")}, want: want{envs: []map[string]model.Scalar{named("job"), named("workflow")}}},
		{
			name: "the container and the steps first, no service",
			job: model.Job{
				Env: named("job"), Container: &model.Container{Env: named("container")},
				Services: []model.Container{{Env: named("service")}}, Steps: []model.Step{{Env: named("step")}},
			},
			want: want{envs: []map[string]model.Scalar{named("container"), named("step"), named("job"), named("workflow")}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.envs, clientEnvironments(&model.Workflow{Env: named("workflow")}, tt.job))
		})
	}
}
