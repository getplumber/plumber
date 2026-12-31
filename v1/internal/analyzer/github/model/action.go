package model

import (
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

const DockerPrefix = "docker://"

const Dockerfile = "Dockerfile"

var (
	ActionFiles = []string{"action.yml", "action.yaml"}
	EntryPoints = []string{"action.js", "index.js", "dist/index.js", "src/index.js"}
)

func RootPaths(files []string) []string {
	out := make([]string, 0, len(files))
	for _, file := range files {
		out = append(out, "/"+file)
	}
	return out
}

type Action struct {
	Inputs map[string]Input
	Runs   Runs

	Plumber File
}

type Input struct {
	Default Scalar
	Type    string
}

type Runs struct {
	Using string
	Main  string
	Image string
	Steps []Step

	Plumber RunsFacts
}

func ParseAction(path string, data []byte) (*Action, error) {
	a := &Action{Plumber: File{Path: path}}
	root, err := a.Plumber.decode(data)
	if err != nil {
		return nil, err
	}
	if root == nil {
		return a, nil
	}
	if root.Kind != yaml.MappingNode {
		a.Plumber.problem(root, "an action is a mapping")
		return a, nil
	}
	a.Inputs = inputs(yamldoc.Value(root, "inputs"), false)
	runs := yamldoc.Value(root, "runs")
	if runs == nil {
		return a, nil
	}
	if runs.Kind != yaml.MappingNode {
		a.Plumber.problem(runs, "runs is a mapping")
		return a, nil
	}
	using := yamldoc.Value(runs, "using")
	if using == nil {
		return a, nil
	}
	a.Runs.Using = using.Value
	a.Runs.Main = scalar(yamldoc.Value(runs, "main"))
	switch strings.ToLower(strings.TrimSpace(using.Value)) {
	case "composite":
		a.Runs.Steps = a.Plumber.steps(yamldoc.Value(runs, "steps"), "the action")
	case "docker":
		if image := yamldoc.Value(runs, "image"); image != nil {
			a.Runs.Image, a.Runs.Plumber.ImageLine = image.Value, image.Line
		}
	}
	return a, nil
}

func inputs(node *yaml.Node, typed bool) map[string]Input {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	out := map[string]Input{}
	yamldoc.Pairs(node, func(key, value *yaml.Node) {
		if value.Kind != yaml.MappingNode {
			return
		}
		input := Input{}
		if typed {
			input.Type = scalar(yamldoc.Value(value, "type"))
		}
		if unset := yamldoc.Value(value, "default"); unset != nil {
			input.Default = located(unset)
		} else if input.Type == "" {
			return
		}
		out[key.Value] = input
	})
	return out
}
