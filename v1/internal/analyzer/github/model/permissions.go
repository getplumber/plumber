package model

import (
	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type Permissions struct {
	Value any `json:"value"`
	Line  int `json:"line"`
}

func permissions(node *yaml.Node) *Permissions {
	key, value := yamldoc.Entry(node, "permissions")
	if key == nil {
		return nil
	}
	return &Permissions{Value: permissionsValue(value), Line: key.Line}
}

func permissionsValue(node *yaml.Node) any {
	switch {
	case node.Kind == yaml.MappingNode:
		scopes := map[string]string{}
		yamldoc.Pairs(node, func(key, value *yaml.Node) { scopes[key.Value] = value.Value })
		return scopes
	case node.Kind == yaml.ScalarNode && node.ShortTag() == "!!str":
		return node.Value
	}
	return nil
}
