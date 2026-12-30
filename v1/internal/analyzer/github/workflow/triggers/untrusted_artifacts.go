package triggers

import (
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/stranger"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type untrustedArtifactsInput struct {
	Downloads []download `json:"downloads"`
}

type download struct {
	Job        string               `json:"job"`
	Events     []stranger.Event     `json:"events"`
	Conditions []stranger.Condition `json:"conditions"`
	Step       stranger.Step        `json:"step"`
	Next       []stranger.Step      `json:"next"`
}

func UntrustedArtifacts(cfg configworkflow.UntrustedArtifacts) check.Check {
	return check.New("untrusted_artifacts", "github.workflow.triggers.untrusted_artifacts", cfg, func(doc *document.Document) (any, error) {
		return untrustedArtifactsInput{Downloads: downloads(doc)}, nil
	}).WithNeeds(need.WithPaths(need.Workflows, need.Imports)...)
}

func downloads(doc *document.Document) []download {
	out := []download{}
	for _, host := range doc.Hosts() {
		if _, follows := host.Started.On["workflow_run"]; !follows {
			continue
		}
		events := stranger.EventsOf(doc, host.Started)
		for _, place := range host.Places {
			for i, s := range place.Steps {
				if !mayDownload(s) {
					continue
				}
				line := s.Plumber.Line
				out = append(out, download{
					Job: place.Job, Events: events,
					Conditions: stranger.ConditionsOf(slices.Concat(host.Conditions, place.ConditionsAt(line)), events),
					Step:       stranger.StepOf(s, place.File, events),
					Next:       stranger.Next(place.After(i), events),
				})
			}
		}
	}
	return out
}

func mayDownload(s model.Step) bool {
	script, _ := model.Lookup(s.With, "script")
	text := strings.ToLower(s.Uses + " " + script.Value + " " + s.Run.Value)
	return strings.Contains(text, "artifact") || strings.Contains(text, "run download")
}
