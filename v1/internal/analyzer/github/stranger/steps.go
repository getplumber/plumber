package stranger

import (
	"cmp"
	"regexp"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/shell"
)

type Step struct {
	Uses       string            `json:"uses"`
	Inputs     map[string]string `json:"inputs"`
	Env        map[string]string `json:"env"`
	Folder     string            `json:"folder"`
	Commands   []shell.Command   `json:"commands"`
	Parsed     bool              `json:"parsed"`
	File       string            `json:"file"`
	Line       int               `json:"line"`
	Conditions []Condition       `json:"conditions"`
	Index      int               `json:"index"`
	Until      int               `json:"until"`
	Later      []document.Range  `json:"later"`
	Canceled   bool              `json:"canceled"`
}

func StepOf(s document.PlacedStep, events []Event) Step {
	inputs := Inputs(s.Step)
	commands, _, parsed := shell.Commands(named(s.Run.Value), shell.Shell{Folder: named(cmp.Or(s.WorkingDirectory, s.Plumber.DefaultFolder))})
	return Step{
		Uses: s.Uses, Inputs: inputs, Env: values(s.Env), Folder: shell.Folder(named(inputs["path"])),
		Commands: append([]shell.Command{}, commands...), Parsed: parsed, File: s.File, Line: s.Plumber.Line,
		Conditions: ConditionsOf(model.Conditions(s.If), events), Index: s.Index, Until: s.Until, Later: append([]document.Range{}, s.Later...), Canceled: s.Plumber.Canceled,
	}
}

func Next(next []document.PlacedStep, events []Event) []Step {
	out := []Step{}
	for _, s := range next {
		out = append(out, StepOf(s, events))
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
