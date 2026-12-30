package document

import (
	"cmp"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

const maxCallers = 20_000

type Caller struct {
	Workflow string   `json:"workflow"`
	Own      bool     `json:"own"`
	Via      []string `json:"via"`
	Anchor   string   `json:"anchor"`
}

type use struct {
	action   *model.Action
	uses     string
	revision string
}

type visitKey struct {
	action *model.Action
	anchor string
}

type visit struct {
	action *model.Action
	caller Caller
}

func (d *Document) Callers() map[string][]Caller {
	d.callersOnce.Do(func() { d.callers = d.findCallers() })
	return d.callers
}

func (d *Document) findCallers() map[string][]Caller {
	out := map[string][]Caller{}
	if d.Lockfile == nil {
		return out
	}
	actions := d.actionsByKey()
	inside := map[*model.Action][]use{}
	for _, a := range actions {
		inside[a] = usesOf(a.Runs.Steps, a.Plumber.Reference, actions)
	}
	total := 0
	for _, w := range d.AllWorkflows() {
		start := Caller{Workflow: w.Plumber.Path, Own: w.Plumber.Reference.Own(), Via: []string{}}
		out[w.Plumber.Path] = []Caller{start}
		var next []visit
		seen := map[visitKey]bool{}
		follow := func(uses []use, caller Caller) {
			for _, u := range uses {
				called := caller
				called.Anchor = cmp.Or(caller.Anchor, u.revision)
				key := visitKey{u.action, called.Anchor}
				if seen[key] {
					continue
				}
				seen[key] = true
				called.Via = append(slices.Clone(caller.Via), u.uses)
				next = append(next, visit{u.action, called})
			}
		}
		for _, job := range w.Jobs {
			follow(usesOf(job.Steps, w.Plumber.Reference, actions), start)
		}
		for len(next) > 0 {
			v := next[0]
			next = next[1:]
			total++
			if total > maxCallers {
				d.Degraded.NotRead("the workflows that reach each action", "there are too many of them")
				return out
			}
			out[v.action.Plumber.Path] = append(out[v.action.Plumber.Path], v.caller)
			follow(inside[v.action], v.caller)
		}
	}
	return out
}

func usesOf(steps []model.Step, from model.Reference, actions map[string]*model.Action) []use {
	var out []use
	for _, step := range steps {
		ref, ok := model.ActionReference(step.Uses, from)
		if !ok || actions[ref.Key()] == nil {
			continue
		}
		u := use{action: actions[ref.Key()], uses: step.Uses}
		if model.NamesRepository(step.Uses) {
			u.revision = ref.Revision()
		}
		out = append(out, u)
	}
	return out
}
