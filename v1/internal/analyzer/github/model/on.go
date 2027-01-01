package model

import (
	"maps"
	"slices"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type On map[string]Event

type Event struct {
	Types      []string         `json:"types,omitempty"`
	Workflows  []string         `json:"workflows,omitempty"`
	Tags       []string         `json:"tags,omitempty"`
	TagsIgnore []string         `json:"tags-ignore,omitempty"`
	Inputs     map[string]Input `json:"-"`

	Plumber EventFacts `json:"-"`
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
			out[key.Value] = Event{
				Types: sequence(yamldoc.Value(value, "types")), Workflows: sequence(yamldoc.Value(value, "workflows")),
				Tags: sequence(yamldoc.Value(value, "tags")), TagsIgnore: sequence(yamldoc.Value(value, "tags-ignore")),
				Inputs:  inputs(yamldoc.Value(value, "inputs"), true),
				Plumber: EventFacts{Line: key.Line},
			}
		})
		return out
	}
	for _, event := range locatedSequence(node) {
		out[event.Value] = Event{Plumber: EventFacts{Line: event.Line}}
	}
	return out
}
