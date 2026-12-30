package workflow

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Services struct {
	setting.Toggle

	DockerInDocker setting.DockerInDocker `json:"docker_in_docker"`
}

func defaultServices() Services {
	return Services{
		Enabled: true,
		DockerInDocker: setting.DockerInDocker{
			Enabled:              true,
			DetectInsecureDaemon: true,
		},
	}
}
