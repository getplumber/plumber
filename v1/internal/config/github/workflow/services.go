package workflow

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Services struct {
	setting.Toggle

	DockerInDocker DockerInDocker `json:"docker_in_docker"`
}

type DockerInDocker struct {
	setting.Toggle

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
