package config

import (
	_ "embed"
	"slices"
)

//go:embed capabilities.yaml
var capabilitiesYAML []byte

func CapabilitiesYAML() []byte {
	return slices.Clone(capabilitiesYAML)
}
