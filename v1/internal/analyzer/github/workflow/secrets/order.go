package secrets

import (
	"iter"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

const (
	uploadAction = "actions/upload-artifact"

	maxFileWork = 100_000
	maxMatches  = 100_000
)

type effects struct {
	checkouts map[int]bool
	uploads   map[int]bool
}

type ordered struct {
	effects

	index int
	last  int
}

type place struct {
	file *model.File
	job  string
	call *document.Call
}

type order struct {
	doc         *document.Document
	calls       *document.Calls
	done        map[*document.Call]effects
	checkouts   []checkout
	uploads     []upload
	later       []map[int]bool
	directories map[string]bool
	patterns    int
	text        document.Budget
	work        int
}

func newOrder(doc *document.Document) *order {
	return &order{
		doc: doc, calls: doc.Calls(), done: map[*document.Call]effects{},
		checkouts: []checkout{}, uploads: []upload{}, directories: map[string]bool{},
	}
}

func (o *order) workflow(w *model.Workflow) {
	o.work, o.text = 0, document.Budget{}
	for _, job := range w.Jobs {
		o.steps(place{file: &w.Plumber, job: job.ID}, slices.All(job.Steps))
	}
	if o.work > maxFileWork {
		o.doc.Degraded.NotRead("the uploads that follow the checkouts of "+w.Plumber.Path, "the file has too many steps to follow")
	}
}

func (o *order) within(texts ...string) bool {
	if !o.text.Spend("", texts...) || len(o.directories)*o.patterns > maxMatches {
		o.work = maxFileWork + 1
	}
	return o.work <= maxFileWork
}

func (o *order) input() credentialsInput {
	for i, later := range o.later {
		o.checkouts[i].Later = append([]int{}, slices.Sorted(maps.Keys(later))...)
	}
	return credentialsInput{Checkouts: o.checkouts, Uploads: o.uploads}
}

func (o *order) steps(at place, steps iter.Seq2[int, model.Step]) effects {
	var each []ordered
	for i, s := range steps {
		o.work++
		if o.work > maxFileWork {
			break
		}
		each = append(each, ordered{effects: o.step(at, s), index: i, last: i + s.Plumber.RunsBeside})
	}
	checkouts, uploads := map[int]bool{}, map[int]bool{}
	for i, e := range slices.Backward(each) {
		for c := range e.checkouts {
			o.add(o.later[c], maps.Keys(uploads))
		}
		o.beside(e, each[i+1:])
		o.add(checkouts, maps.Keys(e.checkouts))
		o.add(uploads, maps.Keys(e.uploads))
	}
	return effects{checkouts: checkouts, uploads: uploads}
}

func (o *order) beside(e ordered, next []ordered) {
	if len(e.uploads) == 0 {
		return
	}
	for _, other := range next {
		o.work++
		if other.index > e.last || o.work > maxFileWork {
			return
		}
		for c := range other.checkouts {
			o.add(o.later[c], maps.Keys(e.uploads))
		}
	}
}

func (o *order) add(set map[int]bool, items iter.Seq[int]) {
	for i := range items {
		o.work++
		if o.work > maxFileWork {
			return
		}
		set[i] = true
	}
}

func (o *order) step(at place, s model.Step) effects {
	ref, ok := model.ActionReference(s.Uses, at.file.Reference)
	if !ok {
		return effects{}
	}
	switch model.FoldName(ref.Name()) {
	case model.CheckoutAction:
		return o.checkout(at, s, ref)
	case uploadAction:
		return o.upload(at, s, ref)
	}
	return o.action(o.calls.Of(s, at.file.Reference, at.call))
}

func (o *order) checkout(at place, s model.Step, ref model.Reference) effects {
	written := input(s, "path", "")
	if !o.within(s.Uses, written) {
		return effects{}
	}
	directory := relative(at.call.Resolve(written))
	o.directories[directory] = true
	if !o.within(directory) {
		return effects{}
	}
	o.checkouts = append(o.checkouts, checkout{
		File: at.file.Path, Line: s.Plumber.Line, Job: at.job, Uses: s.Uses, Ref: ref.Ref,
		PersistCredentials: at.call.Resolve(input(s, "persist-credentials", "true")), Directory: directory,
	})
	o.later = append(o.later, map[int]bool{})
	return effects{checkouts: map[int]bool{len(o.checkouts) - 1: true}}
}

func (o *order) upload(at place, s model.Step, ref model.Reference) effects {
	written := input(s, "path", "")
	if !o.within(s.Uses, written) {
		return effects{}
	}
	paths := at.call.Resolve(written)
	o.patterns += 1 + strings.Count(paths, "\n")
	if !o.within(paths) {
		return effects{}
	}
	o.uploads = append(o.uploads, upload{
		File: at.file.Path, Line: s.Plumber.Line, Uses: s.Uses, Ref: ref.Ref,
		HiddenFiles: at.call.Resolve(input(s, "include-hidden-files", "false")), Patterns: patterns(paths),
	})
	return effects{uploads: map[int]bool{len(o.uploads) - 1: true}}
}

func (o *order) action(call *document.Call) effects {
	if e, seen := o.done[call]; seen || call == nil {
		return e
	}
	o.done[call] = effects{}
	o.done[call] = o.steps(place{file: &call.Action.Plumber, call: call}, call.Steps())
	e := o.done[call]
	if o.work > maxFileWork {
		delete(o.done, call)
	}
	return e
}

func input(s model.Step, name, unset string) string {
	value, ok := model.Lookup(s.With, name)
	if !ok {
		return unset
	}
	return strings.TrimSpace(value.Value)
}

func patterns(text string) []pattern {
	out := []pattern{}
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		p, exclude := strings.CutPrefix(line, "!")
		out = append(out, pattern{Text: line, Path: relative(p), Exclude: exclude})
	}
	return out
}

var workspace = regexp.MustCompile(`(?i)^\$\{\{\s*github\.workspace\s*\}\}/?`)

func relative(p string) string {
	p = strings.TrimSuffix(path.Clean(workspace.ReplaceAllString(p, "")), "/")
	if p == "." {
		return ""
	}
	return p
}
