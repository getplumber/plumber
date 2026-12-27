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

	Runs Runs
}

type Runs struct {
	Using     string
	Image     string
	ImageLine int
	Steps     []Step
}

func ParseAction(path string, data []byte) (*Action, error) {
	a := &Action{Path: path}
	root, err := decode(path, data)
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
