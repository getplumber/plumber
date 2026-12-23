package model

import "gopkg.in/yaml.v3"

type Secrets struct {
	Inherit Scalar            `json:"inherit,omitzero"`
	Named   map[string]Scalar `json:"named,omitempty"`
}

func secrets(node *yaml.Node) *Secrets {
	switch {
	case node == nil:
		return nil
	case node.Kind == yaml.ScalarNode:
		return &Secrets{Inherit: located(node)}
	}
	return &Secrets{Named: scalars(node)}
}
