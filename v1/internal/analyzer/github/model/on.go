package model

import (
	"maps"
	"slices"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type On map[string]Event

type Event struct {
	Workflows []string `json:"workflows,omitempty"`
}

func (o On) Events() []string {
	return append([]string{}, slices.Sorted(maps.Keys(o))...)
}

func on(node *yaml.Node) On {
	if node == nil {
		return nil
	}
	out := On{}
	if node.Kind == yaml.MappingNode {
		yamldoc.Pairs(node, func(key, value *yaml.Node) {
			out[key.Value] = Event{Workflows: sequence(yamldoc.Value(value, "workflows"))}
		})
		return out
	}
	for _, event := range sequence(node) {
		out[event] = Event{}
	}
	return out
}
