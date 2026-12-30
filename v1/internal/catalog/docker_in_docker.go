package catalog

func DockerInDockerIssues(service, daemon string) []Issue {
	return []Issue{
		{
			Code:        service,
			OldCode:     "ISSUE-412",
			Setting:     "docker_in_docker",
			Severity:    SeverityHigh,
			Title:       "Docker-in-Docker service detected",
			Fix:         "build images with a tool that needs no daemon, such as Buildah",
			OWASP:       OWASPSystemConfiguration,
			CWE:         CWE250,
			Description: "A CI/CD job uses a Docker-in-Docker (dind) service. On shared runners running in privileged mode, this enables container escape, lateral movement, and access to secrets from other jobs on the same runner.",
			Remediation: "Replace Docker-in-Docker with a safer alternative such as Kaniko or Buildah for building container images. These tools do not require privileged mode and avoid the security risks of running a Docker daemon inside a CI container.",
			Role:        RolePrivilege,
		},
		{
			Code:        daemon,
			OldCode:     "ISSUE-413",
			Setting:     "docker_in_docker",
			Severity:    SeverityHigh,
			Title:       "Docker-in-Docker with insecure daemon configuration",
			Fix:         "turn TLS on for the Docker daemon, and use port 2376",
			OWASP:       OWASPSystemConfiguration,
			CWE:         CWE306,
			Description: "A CI/CD job uses Docker-in-Docker with an insecure daemon configuration. Setting DOCKER_TLS_CERTDIR to an empty string or using DOCKER_HOST with tcp://...:2375 disables TLS encryption between the CI job and the Docker daemon, allowing network-level eavesdropping and command injection.",
			Remediation: "If Docker-in-Docker is required, ensure TLS is enabled: do not set DOCKER_TLS_CERTDIR to an empty string, and use tcp://docker:2376 (TLS) instead of tcp://docker:2375 (plaintext). Prefer Kaniko or Buildah to avoid this pattern entirely.",
			Role:        RolePrivilege,
		},
	}
}
