// Package services prepares what the checks of gitlab.ci.services decide on.
package services

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/image"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

const (
	tlsCertDir = "DOCKER_TLS_CERTDIR"
	dockerHost = "DOCKER_HOST"
)

type dockerInDockerInput struct {
	Root   tlsVariables           `json:"root"`
	Jobs   []serviceJob           `json:"jobs"`
	Config dockerInDockerSettings `json:"config"`
}

type serviceJob struct {
	tlsVariables

	Name     string        `json:"name"`
	Services []service     `json:"services"`
	Inherits inheritedRoot `json:"inherits"`
}

type inheritedRoot struct {
	TLSCertDir bool `json:"tls_certdir"`
	DockerHost bool `json:"docker_host"`
}

type tlsVariables struct {
	TLSCertDir []document.WrittenVariable `json:"tls_certdir"`
	DockerHost []document.WrittenVariable `json:"docker_host"`
}

type service struct {
	Ref  string `json:"ref"`
	Name string `json:"name"`
	Tag  string `json:"tag"`
	File string `json:"file"`
	Line int    `json:"line"`
}

type dockerInDockerSettings struct {
	DetectInsecureDaemon bool `json:"detect_insecure_daemon"`
}

func DockerInDocker(cfg setting.DockerInDocker) check.Check {
	return check.New("docker_in_docker", "gitlab.ci.services.docker_in_docker", cfg, func(doc *document.Document) (any, error) {
		return dockerInDockerOf(doc, cfg), nil
	}).WithNeeds(need.Pipeline, check.Optional(need.VariableValues))
}

func dockerInDockerOf(doc *document.Document, cfg setting.DockerInDocker) dockerInDockerInput {
	in := dockerInDockerInput{
		Root:   tlsVariablesOf(doc.CI, doc.CI.Variables, ""),
		Jobs:   []serviceJob{},
		Config: dockerInDockerSettings{DetectInsecureDaemon: cfg.DetectInsecureDaemon},
	}
	for _, job := range doc.CI.Jobs {
		if len(job.Services) == 0 {
			continue
		}
		sj := serviceJob{Name: job.Name, Services: []service{}, tlsVariables: tlsVariablesOf(doc.CI, job.Variables, job.Name)}
		global := job.Plumber.GlobalVariables
		sj.Inherits = inheritedRoot{TLSCertDir: global.Includes(tlsCertDir), DockerHost: global.Includes(dockerHost)}
		for _, s := range job.Services {
			name, tag := image.NameAndTag(s.Name)
			sj.Services = append(sj.Services, service{Ref: s.Name, Name: name, Tag: tag, File: s.Plumber.File, Line: s.Plumber.Line})
		}
		in.Jobs = append(in.Jobs, sj)
	}
	return in
}

func tlsVariablesOf(ci *model.Config, vars map[string]model.Variable, job string) tlsVariables {
	out := tlsVariables{TLSCertDir: []document.WrittenVariable{}, DockerHost: []document.WrittenVariable{}}
	for _, v := range document.WrittenVariablesIn(ci, vars, job) {
		switch v.Key {
		case tlsCertDir:
			out.TLSCertDir = append(out.TLSCertDir, v)
		case dockerHost:
			out.DockerHost = append(out.DockerHost, v)
		}
	}
	return out
}
