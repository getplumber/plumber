package services

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/internal/config/gitlab"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

func TestDockerInDocker(t *testing.T) {
	t.Parallel()
	cfg := configgitlab.Default().CI.Services.DockerInDocker
	ck := DockerInDocker(cfg)
	assert.Equal(t, "docker_in_docker", ck.Name)
	assert.Equal(t, "gitlab.ci.services.docker_in_docker", ck.Policy)
	assert.Equal(t, []check.Need{need.Pipeline, check.Optional(need.VariableValues)}, ck.Needs)
	doc := &document.Document{CI: &model.Config{}}
	got, err := ck.Input(doc)
	require.NoError(t, err)
	assert.Equal(t, dockerInDockerOf(doc, cfg), got)
}

func TestDockerInDockerOf(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		ci   *model.Config
		want string
	}{
		{
			name: "services parsed in lower case, the TLS variables the job resolves",
			ci: &model.Config{
				Variables: map[string]model.Variable{"DOCKER_HOST": {Value: "tcp://docker:2375", Plumber: model.VariableFacts{File: ".gitlab-ci.yml", Line: 2}}},
				Jobs: []model.Job{
					{Name: "none"},
					{
						Name:      "dind",
						Services:  []model.Image{{Name: "registry.example.com/mirror/Docker:24-DIND", Plumber: model.ImageFacts{File: "ci/a.yml", Line: 2}}, {Name: "docker:27-dind@sha256:abc", Plumber: model.ImageFacts{File: "ci/a.yml", Line: 3}}},
						Variables: map[string]model.Variable{"docker_tls_certdir": {Value: "", Plumber: model.VariableFacts{File: "ci/a.yml", Line: 4}}},
					},
				},
			},
			want: `{
				"jobs": [{
					"name": "dind",
					"services": [
						{"ref": "registry.example.com/mirror/Docker:24-DIND", "file": "ci/a.yml", "line": 2, "name": "registry.example.com/mirror/docker", "tag": "24-dind"},
						{"ref": "docker:27-dind@sha256:abc", "file": "ci/a.yml", "line": 3, "name": "docker", "tag": "27-dind"}
					],
					"tls_certdir": [{"name": "docker_tls_certdir", "key": "DOCKER_TLS_CERTDIR", "value": "", "job": "dind", "file": "ci/a.yml", "line": 4, "own": false}],
					"docker_host": [{"name": "DOCKER_HOST", "key": "DOCKER_HOST", "value": "tcp://docker:2375", "job": "", "file": ".gitlab-ci.yml", "line": 2, "own": false}]
				}],
				"config": {"detect_insecure_daemon": true}
			}`,
		},
		{
			name: "no service",
			ci:   &model.Config{Jobs: []model.Job{{Name: "build"}}},
			want: `{"jobs": [], "config": {"detect_insecure_daemon": true}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data, err := json.Marshal(dockerInDockerOf(&document.Document{CI: tt.ci}, configci.DockerInDocker{DetectInsecureDaemon: true}))
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(data))
		})
	}
}

func TestLookup(t *testing.T) {
	t.Parallel()
	ci := &model.Config{Variables: map[string]model.Variable{"DOCKER_HOST": {Value: "root"}, "OTHER": {}}}
	root := document.WrittenVariable{Name: "DOCKER_HOST", Key: "DOCKER_HOST", Value: "root"}
	tests := []struct {
		name string
		job  model.Job
		want []document.WrittenVariable
	}{
		{
			name: "the job's in any case, then the root's",
			job:  model.Job{Name: "a", Variables: map[string]model.Variable{"docker_host": {Value: "job"}, "DOCKER_HOST": {Value: "upper"}}},
			want: []document.WrittenVariable{
				{Name: "DOCKER_HOST", Key: "DOCKER_HOST", Value: "upper", Job: "a"},
				{Name: "docker_host", Key: "DOCKER_HOST", Value: "job", Job: "a"},
				root,
			},
		},
		{name: "the root's when the job has none", job: model.Job{Name: "b"}, want: []document.WrittenVariable{root}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, lookup(ci, tt.job, "DOCKER_HOST"))
		})
	}
	assert.Equal(t, []document.WrittenVariable{}, lookup(&model.Config{}, model.Job{}, "DOCKER_HOST"))
}
