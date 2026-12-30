// Package policyinput builds the inputs that several mise policies share: exemptions, tool requests and lockfile matches.
package policyinput

import (
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

type Exemptions struct {
	Packages []string `json:"exempt_packages"`
	Paths    []string `json:"exempt_paths"`
}

func ExemptionsOf(cfg *configmise.Mise) Exemptions {
	return Exemptions{Packages: List(cfg.ExemptPackages), Paths: List(cfg.ExemptPaths)}
}

func List(values []string) []string {
	return append([]string{}, values...)
}
