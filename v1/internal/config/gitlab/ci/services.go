package ci

import "github.com/getplumber/plumber/v1/internal/config/control"

type Services struct {
	control.Toggle

	DockerInDocker DockerInDocker `json:"docker_in_docker"`
}

type DockerInDocker struct {
	control.Toggle

	DetectInsecureDaemon bool `json:"detect_insecure_daemon"`
}

func defaultServices() Services {
	return Services{
		Enabled: true,
		DockerInDocker: DockerInDocker{
			Enabled:              true,
			DetectInsecureDaemon: true,
		},
	}
}

func services() control.Control {
	return control.Control{
		Name:        "ci.services",
		Description: "The services the jobs start.",
		Issues:      control.DockerInDockerIssues("GL-CI-SERVICES-1", "GL-CI-SERVICES-2"),
	}
}
