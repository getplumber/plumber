package github

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync/atomic"

	ghapi "github.com/cli/go-gh/v2/pkg/api"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

const (
	blobFields = "mode object { ... on Blob { text isBinary isTruncated } }"
	dockerfile = "dockerfile"
	symlink    = 0o120000

	maxLostAlone = 3
)

type blob struct {
	Text        *string `json:"text"`
	IsBinary    bool    `json:"isBinary"`
	IsTruncated bool    `json:"isTruncated"`
}

type entry struct {
	Mode   int   `json:"mode"`
	Object *blob `json:"object"`
}

type repositoryAnswer struct {
	model.Repository
	model.Revision

	Commit *model.GitObject              `json:"commit"`
	Files  map[string]*entry             `json:"files"`
	Nodes  []model.SecurityVulnerability `json:"nodes"`

	repositoryErr error
}

type candidate struct {
	alias  string
	path   string
	fields string
}

type definition struct {
	commit string
	path   string
	text   string
	err    error
	public bool

	entryPoints     []string
	answer          *repositoryAnswer
	vulnerabilities []model.SecurityVulnerability
	advisoriesErr   error
}

type batch struct {
	params    strings.Builder
	fields    strings.Builder
	variables map[string]any
}

func (b *batch) variable(name, kind string, value any) string {
	b.variables[name] = value
	fmt.Fprintf(&b.params, "$%s:%s,", name, kind)
	return "$" + name
}

func (b *batch) query() string {
	return "query(" + strings.TrimSuffix(b.params.String(), ",") + ") {\n" + b.fields.String() + "}"
}

type answers[A any] struct {
	found  map[string]*A
	failed map[string]error
	err    error
}

func send[A any](ctx context.Context, client *ghapi.GraphQLClient, b *batch) answers[A] {
	a := answers[A]{found: map[string]*A{}}
	a.failed, a.err = failures(client.DoWithContext(ctx, b.query(), b.variables, &a.found))
	return a
}

func (a answers[A]) of(alias string) (*A, error) {
	if err := cmp.Or(a.err, a.failed[alias]); err != nil {
		return nil, err
	}
	if a.found[alias] == nil {
		return nil, errNoAnswer
	}
	return a.found[alias], nil
}

func repositoryAlias(i int) string {
	return fmt.Sprintf("r%d", i)
}

func advisoriesAlias(i int) string {
	return fmt.Sprintf("a%d", i)
}

type attempts struct {
	lost atomic.Int64
	last atomic.Pointer[error]
}

func (a *attempts) do(read func() error) error {
	if a.lost.Load() >= maxLostAlone {
		return *a.last.Load()
	}
	err := read()
	if unfinished(err) {
		a.last.Store(&err)
		a.lost.Add(1)
	}
	return err
}

func inHalves[T any](items []T, ask func([]T) error, lost func([]T, error)) {
	alone := 0
	var last error
	var try func([]T)
	try = func(part []T) {
		if alone == maxLostAlone {
			lost(part, last)
			return
		}
		err := ask(part)
		switch half := len(part) / 2; {
		case !unfinished(err):
		case half == 0:
			alone++
			last = err
			lost(part, err)
		default:
			try(part[:half])
			try(part[half:])
		}
	}
	try(items)
}

func readDefinitions(ctx context.Context, client *ghapi.GraphQLClient, imports []imported) []definition {
	var out []definition
	add := func(part []imported, got answers[repositoryAnswer]) {
		for i, imp := range part {
			out = append(out, imp.read(got, i))
		}
	}
	inHalves(imports, func(part []imported) error {
		got := send[repositoryAnswer](ctx, client, definitionsQuery(part))
		if !unfinished(got.err) {
			add(part, got)
		}
		return got.err
	}, func(part []imported, err error) { add(part, answers[repositoryAnswer]{err: err}) })
	return out
}

func (i imported) read(got answers[repositoryAnswer], n int) definition {
	var d definition
	if answer, err := got.of(repositoryAlias(n)); err != nil {
		d.err = err
	} else {
		d = i.definition(answer)
		d.answer = answer
	}
	if i.asks.advisories {
		d.vulnerabilities, d.advisoriesErr = vulnerabilities(i.ref, got, advisoriesAlias(n))
	}
	return d
}

func unfinished(err error) bool {
	if e, ok := errors.AsType[*ghapi.HTTPError](err); ok {
		return e.StatusCode >= http.StatusInternalServerError
	}
	if e, ok := errors.AsType[*ghapi.GraphQLError](err); ok {
		return len(e.Errors) > 0 && !slices.ContainsFunc(e.Errors, func(item ghapi.GraphQLErrorItem) bool { return !gaveUp(item) })
	}
	e, ok := errors.AsType[net.Error](err)
	return ok && e.Timeout()
}

func gaveUp(item ghapi.GraphQLErrorItem) bool {
	return len(item.Path) == 0 && item.Type == "" &&
		(strings.HasPrefix(item.Message, "Something went wrong while executing your query") ||
			strings.HasPrefix(item.Message, "We couldn't respond to your request in time"))
}

func (i imported) definition(a *repositoryAnswer) definition {
	if a.Commit == nil {
		return definition{err: missing("no ref " + i.ref.Ref)}
	}
	files := i.files()
	for _, file := range files {
		e := a.Files[file.alias]
		switch {
		case e == nil:
		case file.alias == dockerfile:
			return definition{commit: a.Commit.OID}
		case e.Mode == symlink:
			return definition{err: fmt.Errorf("%s is a symbolic link", file.path)}
		case e.Object == nil || e.Object.Text == nil || e.Object.IsBinary || e.Object.IsTruncated:
			return definition{err: fmt.Errorf("%s is binary or too large", file.path)}
		default:
			return definition{commit: a.Commit.OID, path: file.path, text: *e.Object.Text, entryPoints: i.entryPoints(a)}
		}
	}
	return definition{err: missing("no file " + files[0].path)}
}

type missing string

func (m missing) Error() string { return string(m) }

func (missing) Is(target error) bool { return target == fs.ErrNotExist }

func entryPointAlias(n int) string {
	return fmt.Sprintf("entry%d", n)
}

func (i imported) entryPoints(a *repositoryAnswer) []string {
	var out []string
	for n, file := range model.EntryPoints {
		if a.Files[entryPointAlias(n)] != nil {
			out = append(out, path.Join(i.ref.Path, file))
		}
	}
	return out
}

func definitionsQuery(imports []imported) *batch {
	b := &batch{variables: map[string]any{}}
	for i, imp := range imports {
		variable := func(name, value string) string {
			return b.variable(fmt.Sprintf("%s%d", name, i), "String!", value)
		}
		commit := variable("commit", imp.ref.Ref+"^{commit}")
		fmt.Fprintf(&b.fields, "%s: repository(owner:%s,name:%s) { commit: object(expression:%s) { oid } files: object(expression:%s) { ... on Commit {",
			repositoryAlias(i), variable("owner", imp.ref.Owner), variable("name", imp.ref.Repo), commit, commit)
		for _, file := range imp.files() {
			fmt.Fprintf(&b.fields, " %s: file(path:%s) { %s }", file.alias, variable(file.alias, file.path), file.fields)
		}
		if imp.asks.sources {
			for n, file := range model.EntryPoints {
				fmt.Fprintf(&b.fields, " %s: file(path:%s) { mode }", entryPointAlias(n), variable(entryPointAlias(n)+"_", path.Join(imp.ref.Path, file)))
			}
		}
		b.fields.WriteString(" } }" + imp.asks.fields(imp.ref, variable) + " }\n")
		if imp.asks.advisories {
			fmt.Fprintf(&b.fields, "%s: securityVulnerabilities(ecosystem:ACTIONS,package:%s,first:100) { nodes { %s } }\n",
				advisoriesAlias(i), variable("package", imp.ref.Owner+"/"+imp.ref.Repo), vulnerabilityFields)
		}
	}
	return b
}

func failures(err error) (map[string]error, error) {
	e, ok := errors.AsType[*ghapi.GraphQLError](err)
	wholeQuery := func(item ghapi.GraphQLErrorItem) bool { return len(item.Path) == 0 || item.Path[0] == "query" }
	if !ok || slices.ContainsFunc(e.Errors, wholeQuery) {
		return nil, err
	}
	failed := map[string]error{}
	for _, item := range e.Errors {
		if len(item.Path) > 1 && item.Type == "NOT_FOUND" {
			continue
		}
		failed[fmt.Sprint(item.Path[0])] = &ghapi.GraphQLError{Errors: []ghapi.GraphQLErrorItem{item}}
	}
	return failed, nil
}

func (i imported) files() []candidate {
	if i.workflow {
		return []candidate{{alias: "file", path: i.ref.Path, fields: blobFields}}
	}
	var files []candidate
	for _, name := range model.ActionFiles {
		files = append(files, candidate{alias: "file_" + strings.TrimPrefix(path.Ext(name), "."), path: path.Join(i.ref.Path, name), fields: blobFields})
	}
	return append(files, candidate{alias: dockerfile, path: path.Join(i.ref.Path, model.Dockerfile), fields: "mode"})
}
