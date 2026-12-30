// Package services prepares what the checks of github.workflow.services decide on.
package services

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/image"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

type dockerInDockerInput struct {
	Jobs   []serviceJob           `json:"jobs"`
	Config dockerInDockerSettings `json:"config"`
}

type serviceJob struct {
	Name       string            `json:"name"`
	File       string            `json:"file"`
	Services   []service         `json:"services"`
	DockerHost []writtenVariable `json:"docker_host"`
}

type service struct {
	Line       int               `json:"line"`
	Ref        string            `json:"ref"`
	Name       string            `json:"name"`
	Tag        string            `json:"tag"`
	TLSCertDir []writtenVariable `json:"tls_certdir"`
}

type writtenVariable struct {
	Line  int    `json:"line"`
	Value string `json:"value"`
}

type dockerInDockerSettings struct {
	DetectInsecureDaemon bool `json:"detect_insecure_daemon"`
}

func DockerInDocker(cfg setting.DockerInDocker) check.Check {
	return check.New("docker_in_docker", "github.workflow.services.docker_in_docker", cfg, func(doc *document.Document) (any, error) {
		return dockerInDockerInput{Jobs: serviceJobs(doc), Config: dockerInDockerSettings{DetectInsecureDaemon: cfg.DetectInsecureDaemon}}, nil
	}).WithNeeds(need.Workflows, need.Imports)
}

func serviceJobs(doc *document.Document) []serviceJob {
	out := []serviceJob{}
	text := document.Budget{}
	for _, w := range doc.AllWorkflows() {
		for _, job := range w.Jobs {
			if len(job.Services) == 0 || !text.Spend(w.Plumber.Path, job.ID) {
				continue
			}
			out = append(out, serviceJob{
				Name: job.ID, File: w.Plumber.Path, Services: services(job, w.Plumber.Path, text),
				DockerHost: settings("DOCKER_HOST", w.Plumber.Path, text, clientEnvironments(w, job)...),
			})
		}
	}
	text.Report(doc, "the services")
	return out
}

func services(job model.Job, file string, text document.Budget) []service {
	out := []service{}
	for _, s := range job.Services {
		for _, ref := range s.References() {
			if text.Spend(file, ref) {
				name, tag := image.NameAndTag(ref)
				out = append(out, service{Line: s.Plumber.Line, Ref: ref, Name: name, Tag: tag, TLSCertDir: settings("DOCKER_TLS_CERTDIR", file, text, s.Env)})
			}
		}
	}
	return out
}

func settings(name, file string, text document.Budget, envs ...map[string]model.Scalar) []writtenVariable {
	out := []writtenVariable{}
	for _, env := range envs {
		if v, ok := env[name]; ok && text.Spend(file, v.Value) {
			out = append(out, writtenVariable{Line: v.Line, Value: v.Value})
		}
	}
	return out
}

func clientEnvironments(w *model.Workflow, job model.Job) []map[string]model.Scalar {
	var out []map[string]model.Scalar
	if job.Container != nil {
		out = append(out, job.Container.Env)
	}
	for _, s := range job.Steps {
		out = append(out, s.Env)
	}
	return append(out, job.Env, w.Env)
}
