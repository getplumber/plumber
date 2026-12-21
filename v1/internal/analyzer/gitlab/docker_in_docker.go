package gitlab

import (
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/control/container"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

type dockerInDockerInput struct {
	Jobs   []serviceJob           `json:"jobs"`
	Config dockerInDockerSettings `json:"config"`
}

type serviceJob struct {
	Name       string            `json:"name"`
	Services   []service         `json:"services"`
	TLSCertDir []writtenVariable `json:"tls_certdir"`
	DockerHost []writtenVariable `json:"docker_host"`
}

type service struct {
	model.Image

	Name string `json:"name"`
	Tag  string `json:"tag"`
}

type dockerInDockerSettings struct {
	DetectInsecureDaemon bool `json:"detect_insecure_daemon"`
}

func dockerInDocker(cfg configgitlab.DockerInDocker) check.Check {
	return check.New("docker_in_docker", "gitlab.pipeline.docker_in_docker", cfg, func(doc *Document) (any, error) {
		return dockerInDockerOf(doc, cfg), nil
	}).Reads(pipeline, check.Optional(variables))
}

func dockerInDockerOf(doc *Document, cfg configgitlab.DockerInDocker) dockerInDockerInput {
	in := dockerInDockerInput{
		Jobs:   []serviceJob{},
		Config: dockerInDockerSettings{DetectInsecureDaemon: cfg.DetectInsecureDaemon},
	}
	for _, job := range doc.CI.Jobs {
		if len(job.Services) == 0 {
			continue
		}
		sj := serviceJob{
			Name:       job.Name,
			Services:   []service{},
			TLSCertDir: lookup(doc.CI, job, "DOCKER_TLS_CERTDIR"),
			DockerHost: lookup(doc.CI, job, "DOCKER_HOST"),
		}
		for _, s := range job.Services {
			ref := container.ParseReference(strings.ToLower(s.Ref))
			if ref.Digest != "" {
				ref = container.ParseReference(ref.Name)
			}
			sj.Services = append(sj.Services, service{Image: s, Name: ref.Name, Tag: ref.Tag})
		}
		in.Jobs = append(in.Jobs, sj)
	}
	return in
}

func lookup(ci *model.Config, job model.Job, name string) []writtenVariable {
	out := []writtenVariable{}
	for _, v := range slices.Concat(written(ci, job.Variables, job.Name), written(ci, ci.Variables, "")) {
		if v.Key == name {
			out = append(out, v)
		}
	}
	return out
}
