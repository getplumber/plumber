package config

import (
	"github.com/getplumber/plumber/v1/pkg/config/github"
	"github.com/getplumber/plumber/v1/pkg/config/gitlab"
	"github.com/getplumber/plumber/v1/pkg/config/mise"
)

// Default returns the built-in default configuration, the one a run starts
// from: every control of both providers with the values of
// defaultConfig/.plumber.yaml in the old CLI, the analyze defaults, and the
// mise-en-place checks turned off. It has no score gate: the 100 points a run
// needs when the configuration sets no gate are for analyze to apply, because
// a min_points here would also gate a run that sets min_score only. Each call
// returns new values, so a caller can change them.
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
