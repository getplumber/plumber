package stranger

import (
	"cmp"
	"regexp"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/capability"
)

type Step struct {
	Uses       string               `json:"uses"`
	Inputs     map[string]string    `json:"inputs"`
	Env        map[string]string    `json:"env"`
	Folder     string               `json:"folder"`
	Commands   []capability.Command `json:"commands"`
	Parsed     bool                 `json:"parsed"`
	File       string               `json:"file"`
	Line       int                  `json:"line"`
	Conditions []Condition          `json:"conditions"`
}

func StepOf(s model.Step, file string, events []Event) Step {
	inputs := Inputs(s)
	commands, _, parsed := capability.Commands(named(s.Run.Value), capability.Shell{Folder: named(cmp.Or(s.WorkingDirectory, s.Plumber.DefaultFolder))})
	return Step{
		Uses: s.Uses, Inputs: inputs, Env: values(s.Env), Folder: capability.Folder(named(inputs["path"])),
		Commands: append([]capability.Command{}, commands...), Parsed: parsed, File: file, Line: s.Plumber.Line,
		Conditions: ConditionsOf(model.Conditions(s.If), events),
	}
}

func Next(next []document.PlacedStep, events []Event) []Step {
	out := []Step{}
	for _, s := range next {
		out = append(out, StepOf(s.Step, s.File, events))
	}
	return out
}

var notInName = regexp.MustCompile(`\W+`)

func named(text string) string {
	return expression.ReplaceAll(text, func(found string) string {
		switch inner := expression.Unwrap(found); inner {
		case "github.workspace":
			return "${GITHUB_WORKSPACE}"
		case "runner.temp":
			return "${RUNNER_TEMP}"
		default:
			return "${E_" + notInName.ReplaceAllString(inner, "_") + "}"
		}
	})
}

func values(from map[string]model.Scalar) map[string]string {
	out := map[string]string{}
	for name, value := range from {
		out[name] = value.Value
	}
	return out
}

func Inputs(s model.Step) map[string]string {
	out := map[string]string{}
	for name, value := range s.With {
		out[strings.ToLower(name)] = value.Value
	}
	return out
}
