package model

import (
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

const DockerPrefix = "docker://"

var ActionFiles = []string{"action.yml", "action.yaml"}

type Action struct {
	File

	Inputs map[string]Input
	Runs   Runs
}

type Input struct {
	Default Scalar
}

type Runs struct {
	Using     string
	Image     string
	ImageLine int
	Steps     []Step
}

func ParseAction(path string, data []byte) (*Action, error) {
	a := &Action{Path: path}
	root, err := decode(data)
	if err != nil {
		return nil, err
	}
	if root == nil {
		return a, nil
	}
	if root.Kind != yaml.MappingNode {
		a.problem(root, "an action is a mapping")
		return a, nil
	}
	a.Inputs = inputs(yamldoc.Value(root, "inputs"))
	runs := yamldoc.Value(root, "runs")
	if runs == nil {
		return a, nil
	}
	if runs.Kind != yaml.MappingNode {
		a.problem(runs, "runs is a mapping")
		return a, nil
	}
	using := yamldoc.Value(runs, "using")
	if using == nil {
		return a, nil
	}
	a.Runs.Using = using.Value
	switch strings.ToLower(strings.TrimSpace(using.Value)) {
	case "composite":
		a.Runs.Steps = a.steps(yamldoc.Value(runs, "steps"), "the action")
	case "docker":
		if image := yamldoc.Value(runs, "image"); image != nil {
			a.Runs.Image, a.Runs.ImageLine = image.Value, image.Line
		}
	}
	return a, nil
}

func inputs(node *yaml.Node) map[string]Input {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	out := map[string]Input{}
	yamldoc.Pairs(node, func(key, value *yaml.Node) {
		if value.Kind != yaml.MappingNode {
			return
		}
		if unset := yamldoc.Value(value, "default"); unset != nil {
			out[key.Value] = Input{Default: located(unset)}
		}
	})
	return out
}
