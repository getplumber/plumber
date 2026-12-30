package config

import (
	"github.com/getplumber/plumber/v1/internal/config/github"
	"github.com/getplumber/plumber/v1/internal/config/gitlab"
	"github.com/getplumber/plumber/v1/internal/config/mise"
)

func Default() *Config {
	return &Config{
		Version: "3.0",
		Github:  github.Default(),
		Gitlab:  gitlab.Default(),
		Mise:    mise.Default(),
	}
}
