package config

import (
	"github.com/getplumber/plumber/v1/pkg/config/github"
	"github.com/getplumber/plumber/v1/pkg/config/gitlab"
	"github.com/getplumber/plumber/v1/pkg/config/mise"
)

func Default() *Config {
	return &Config{
		Version: "3.0",
		Analyze: Analyze{
			ScoreProfile: "v4",
		},
		Github: github.Default(),
		Gitlab: gitlab.Default(),
		Mise:   mise.Default(),
	}
}
