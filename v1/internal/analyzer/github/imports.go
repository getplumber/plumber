package github

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/cli/go-gh/v2/pkg/auth"
	"golang.org/x/sync/errgroup"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/check"
	providergithub "github.com/getplumber/plumber/v1/internal/provider/github"
	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

const (
	maxNested       = 100
	queryImports    = 50
	parallelQueries = 4
)

type connection interface {
	Session(ctx context.Context) (*providergithub.Session, error)
}

func session(ctx context.Context, in analyzer.Input) (*providergithub.Session, error) {
	c, ok := in.Provider.(connection)
	if !ok {
		return nil, fmt.Errorf("%s gives no GitHub session", in.Provider.Name())
	}
	return c.Session(ctx)
}

type imported struct {
	ref      model.Reference
	workflow bool
	chain    []string
	asks     asks
}

func (i imported) String() string {
	if i.workflow {
		return "the reusable workflow " + i.ref.String()
	}
	return "the action " + i.ref.String()
}

type importer struct {
	in     analyzer.Input
	doc    *document.Document
	reader *importReader

	seen   map[string]bool
	next   []imported
	nested int
}

func newImporter(in analyzer.Input, doc *document.Document, controls []check.Control) *importer {
	return &importer{in: in, doc: doc, reader: newImportReader(in, doc, controls), seen: map[string]bool{}}
}

func (i *importer) run(ctx context.Context) error {
	for _, w := range i.doc.Workflows {
		i.workflow(w, imported{chain: []string{w.Plumber.Path}})
	}
	i.reader.ownSource()
	if len(i.next) == 0 && len(i.reader.sources) == 0 {
		return nil
	}
	if i.in.Offline() {
		i.in.Log.Warn().Msgf("github: offline, %s", unreadImports(len(i.next)))
		i.doc.Imports.Unread += len(i.next)
		return nil
	}
	s, err := session(ctx, i.in)
	if err != nil {
		return err
	}
	if auth.IsEnterprise(s.Host) {
		i.reader.enterprise(i.next)
	}
	for len(i.next) > 0 {
		level := i.next
		i.next = nil
		i.level(ctx, s, level)
	}
	i.reader.categories(ctx, s)
	i.reader.versions(ctx, s)
	i.reader.readSources(ctx, s)
	if capped := i.nested - maxNested; capped > 0 {
		i.doc.Imports.Unread += capped
		i.in.Degraded.NotRead(fmt.Sprintf("%d more nested imports", capped), fmt.Sprintf("a run reads %d at most", maxNested))
	}
	return nil
}

func unreadImports(n int) string {
	if n == 1 {
		return "1 import from another repository isn't read"
	}
	return fmt.Sprintf("%d imports from other repositories aren't read", n)
}

func (i *importer) level(ctx context.Context, s *providergithub.Session, level []imported) {
	read := i.read(ctx, s, level)
	i.reader.readPublic(ctx, s, level, read)
	for n, d := range read {
		i.add(s, level[n], d)
	}
}

func (i *importer) read(ctx context.Context, s *providergithub.Session, level []imported) []definition {
	if s.Anonymous {
		return i.reader.anonymous(ctx, s, level)
	}
	chunks := slices.Collect(slices.Chunk(level, queryImports))
	definitions := make([][]definition, len(chunks))
	var g errgroup.Group
	g.SetLimit(parallelQueries)
	for n, chunk := range chunks {
		g.Go(func() error {
			definitions[n] = readDefinitions(ctx, s.GraphQL, chunk)
			return nil
		})
	}
	_ = g.Wait() //nolint:errcheck // each import keeps its own error
	return slices.Concat(definitions...)
}

func (i *importer) notRead(imp imported, why string) {
	i.doc.Imports.Unread++
	i.in.Degraded.NotRead(imp.String(), why)
}

func (i *importer) add(s *providergithub.Session, imp imported, d definition) {
	i.reader.add(imp, d)
	i.reader.source(imp, s.Host, d)
	if d.err != nil {
		i.notRead(imp, reason(d.err))
		return
	}
	if d.path == "" {
		return
	}
	if imp.workflow && d.commit == s.SHA && strings.EqualFold(imp.ref.Owner, s.Owner) && strings.EqualFold(imp.ref.Repo, s.Repo) {
		i.ownWorkflow(imp.ref)
		return
	}
	address := blobURL(s.Host, imp.ref, d.path)
	var err error
	if imp.workflow {
		err = i.addWorkflow(address, imp, []byte(d.text))
	} else {
		err = i.addAction(address, imp, []byte(d.text))
	}
	if err != nil {
		i.notRead(imp, document.InvalidFile{Path: address, Err: err}.String())
	}
}

func (i *importer) ownWorkflow(ref model.Reference) {
	for _, w := range i.doc.Workflows {
		if w.Plumber.Path == ref.Path {
			if i.doc.Imports.Own == nil {
				i.doc.Imports.Own = map[string]*model.Workflow{}
			}
			i.doc.Imports.Own[ref.Key()] = w
		}
	}
}

func (i *importer) addWorkflow(file string, imp imported, data []byte) error {
	w, err := model.Parse(file, data)
	if err != nil {
		return err
	}
	if err := i.doc.Admit(w.Plumber); err != nil {
		return err
	}
	w.Plumber.Reference, w.Plumber.Chain = imp.ref, imp.chain
	i.doc.Imports.Workflows = append(i.doc.Imports.Workflows, w)
	i.workflow(w, imp)
	return nil
}

func (i *importer) addAction(file string, imp imported, data []byte) error {
	a, err := model.ParseAction(file, data)
	if err != nil {
		return err
	}
	if err := i.doc.Admit(a.Plumber); err != nil {
		return err
	}
	a.Plumber.Reference, a.Plumber.Chain = imp.ref, imp.chain
	i.doc.Imports.Actions = append(i.doc.Imports.Actions, a)
	i.steps(a.Runs.Steps, imp)
	return nil
}

func (i *importer) workflow(w *model.Workflow, from imported) {
	for _, job := range w.Jobs {
		if ref, ok := model.WorkflowReference(job.Uses, from.ref); ok && !ref.Own() {
			i.follow(imported{ref: ref, workflow: true}, from)
		}
		i.steps(job.Steps, from)
	}
}

func (i *importer) steps(steps []model.Step, from imported) {
	for _, step := range steps {
		if ref, ok := model.ActionReference(step.Uses, from.ref); ok {
			i.follow(imported{ref: ref}, from)
		}
	}
}

func (i *importer) follow(imp, from imported) {
	if i.seen[imp.ref.Key()] {
		return
	}
	i.seen[imp.ref.Key()] = true
	imp.chain = append(slices.Clone(from.chain), imp.ref.String())
	if imp.ref.Own() {
		i.own(imp)
		return
	}
	if !from.ref.Own() {
		i.nested++
		if i.nested > maxNested {
			return
		}
	}
	imp.asks = i.reader.asks(imp.ref)
	i.next = append(i.next, imp)
}

func (i *importer) own(imp imported) {
	file, data, err := readAction(i.in.Files, imp.ref.Path)
	switch {
	case file == "":
		i.in.Log.Debug().Msgf("github: %s isn't in the repository, so it isn't read", imp)
	case err != nil:
		i.notRead(imp, reason(err))
	default:
		err := i.addAction(file, imp, data)
		if errors.Is(err, yamldoc.ErrTooManyCopies) {
			i.doc.Imports.Unread++
			i.in.Degraded.NotRead(file, err.Error())
			return
		}
		if err != nil {
			i.doc.Imports.Invalid = append(i.doc.Imports.Invalid, document.InvalidFile{Path: file, Err: err})
		}
	}
}

func readAction(files fs.FS, dir string) (file string, data []byte, err error) {
	for _, name := range model.ActionFiles {
		file := path.Join(dir, name)
		data, err := fs.ReadFile(files, file)
		if !errors.Is(err, fs.ErrNotExist) {
			return file, data, err
		}
		if _, err := fs.Lstat(files, file); err == nil {
			return file, nil, fmt.Errorf("%s is a symbolic link to a file that isn't read", file)
		}
	}
	return "", nil, nil
}
