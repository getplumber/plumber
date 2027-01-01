package document

import (
	"fmt"
	"iter"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

const (
	maxCallsPerAction = 64
	maxInputs         = 100
	maxInputLen       = 100
	maxInputWork      = 200_000
)

type Call struct {
	Action *model.Action

	inputs Inputs
}

type Inputs map[string]string

func (c *Call) Steps() iter.Seq2[int, model.Step] {
	return func(yield func(int, model.Step) bool) {
		for i, s := range c.Action.Runs.Steps {
			if !expression.NeverTrue(s.If, c.inputs) && !yield(i, s) {
				return
			}
		}
	}
}

func (c *Call) Resolve(text string) string {
	if c == nil {
		return text
	}
	return c.inputs.resolve(text)
}

func (in Inputs) resolve(text string) string {
	return expression.ReplaceAll(text, func(e string) string {
		if name, ok := expression.InputName(expression.Unwrap(e)); ok {
			if value, ok := in[name]; ok {
				return value
			}
		}
		return e
	})
}

type Calls struct {
	actions map[string]*model.Action
	made    map[string]map[string]*Call
	work    int
}

func (d *Document) Calls() *Calls {
	c := &Calls{actions: map[string]*model.Action{}, made: map[string]map[string]*Call{}}
	for _, a := range d.Imports.Actions {
		c.actions[a.Plumber.Reference.Key()] = a
	}
	return c
}

func (c *Calls) Of(step model.Step, from model.Reference, caller *Call) *Call {
	ref, ok := model.ActionReference(step.Uses, from)
	if !ok {
		return nil
	}
	name := ref.Key()
	action := c.actions[name]
	if action == nil {
		return nil
	}
	var inputs, given Inputs
	if caller != nil {
		given = caller.inputs
	}
	if c.work += len(action.Inputs) + len(step.With); c.work <= maxInputWork {
		inputs = Passed(action.Inputs, step.With, given)
	}
	made := c.made[name]
	if made == nil {
		made = map[string]*Call{}
		c.made[name] = made
	}
	key := fmt.Sprintf("%q", inputs)
	if made[key] == nil && len(made) >= maxCallsPerAction {
		inputs, key = nil, fmt.Sprintf("%q", map[string]string{})
	}
	if made[key] == nil {
		made[key] = &Call{Action: action, inputs: inputs}
	}
	return made[key]
}

func Passed(inputs map[string]model.Input, with map[string]model.Scalar, caller Inputs) Inputs {
	if len(inputs) > maxInputs || len(with) > maxInputs {
		return nil
	}
	out := Inputs{}
	for name, input := range inputs {
		if value, ok := literal(input.Default, nil); ok {
			out[strings.ToLower(name)] = value
		}
	}
	for name, written := range with {
		name = strings.ToLower(name)
		delete(out, name)
		if value, ok := literal(written, caller); ok {
			out[name] = value
		}
	}
	for name, input := range inputs {
		if input.Type != "" && input.Type != "string" {
			delete(out, strings.ToLower(name))
		}
	}
	return out
}

func literal(s model.Scalar, caller Inputs) (string, bool) {
	if s.Rewritten || len(s.Value) > maxInputLen {
		return "", false
	}
	text := caller.resolve(s.Value)
	return text, len(text) <= maxInputLen && !strings.Contains(text, "${{")
}

type Walk struct {
	calls *Calls
	seen  map[*Call]bool
	next  []*Call
}

func (c *Calls) Walk() *Walk {
	return &Walk{calls: c, seen: map[*Call]bool{}}
}

func (w *Walk) Follow(step model.Step, from model.Reference, caller *Call) {
	if call := w.calls.Of(step, from, caller); call != nil && !w.seen[call] {
		w.seen[call] = true
		w.next = append(w.next, call)
	}
}

func (w *Walk) All() iter.Seq[*Call] {
	return func(yield func(*Call) bool) {
		for len(w.next) > 0 {
			call := w.next[0]
			w.next = w.next[1:]
			if !yield(call) {
				return
			}
		}
	}
}

func (d *Document) running() map[*model.Action]map[int]bool {
	out := map[*model.Action]map[int]bool{}
	walk := d.Calls().Walk()
	for _, w := range d.AllWorkflows() {
		for _, job := range w.Jobs {
			for _, step := range job.Steps {
				walk.Follow(step, w.Plumber.Reference, nil)
			}
		}
	}
	for call := range walk.All() {
		if out[call.Action] == nil {
			out[call.Action] = map[int]bool{}
		}
		for i, step := range call.Steps() {
			out[call.Action][i] = true
			walk.Follow(step, call.Action.Plumber.Reference, call)
		}
	}
	return out
}

func (d *Document) Actions() []*model.Action {
	d.called.once.Do(func() { d.called.actions = d.calledActions() })
	return d.called.actions
}

func (d *Document) calledActions() []*model.Action {
	running := d.running()
	var out []*model.Action
	for _, a := range d.Imports.Actions {
		if steps, called := running[a]; called {
			run := *a
			run.Runs.Steps = nil
			for i, step := range a.Runs.Steps {
				if steps[i] {
					run.Runs.Steps = append(run.Runs.Steps, step)
				}
			}
			out = append(out, &run)
		}
	}
	return out
}
