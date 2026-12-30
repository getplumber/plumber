package config

import (
	_ "embed"
	"slices"

	"gopkg.in/yaml.v3"
)

//go:embed capabilities.yaml
var capabilitiesYAML []byte

func BuiltinCapabilities() []Capability {
	var doc map[string]any
	if err := yaml.Unmarshal(capabilitiesYAML, &doc); err != nil {
		panic("the built-in capabilities.yaml doesn't decode: " + err.Error())
	}
	var out []Capability
	if err := decodeSetting(doc["capabilities"], &out); err != nil {
		panic("the built-in capabilities.yaml doesn't decode: " + err.Error())
	}
	return out
}

func EffectiveCapabilities(declared []Capability) []Capability {
	out := slices.Clone(declared)
	for _, b := range BuiltinCapabilities() {
		if !slices.ContainsFunc(declared, func(d Capability) bool { return d.Name == b.Name }) {
			out = append(out, b)
		}
	}
	return out
}
