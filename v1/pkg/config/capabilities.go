package config

import (
	_ "embed"
	"encoding/json/v2"
	"slices"

	"gopkg.in/yaml.v3"
)

//go:embed capabilities.yaml
var capabilitiesYAML []byte

func CapabilitiesYAML() []byte {
	return slices.Clone(capabilitiesYAML)
}

func BuiltinCapabilities() []Capability {
	var doc map[string]any
	if err := yaml.Unmarshal(capabilitiesYAML, &doc); err != nil {
		panic("the built-in capabilities.yaml doesn't decode: " + err.Error())
	}
	data, err := json.Marshal(doc)
	if err != nil {
		panic("the built-in capabilities.yaml doesn't encode: " + err.Error())
	}
	var out struct {
		Capabilities []Capability `json:"capabilities"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		panic("the built-in capabilities.yaml doesn't decode: " + err.Error())
	}
	return out.Capabilities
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
