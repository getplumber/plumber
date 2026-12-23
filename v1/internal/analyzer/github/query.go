package github

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	ghapi "github.com/cli/go-gh/v2/pkg/api"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

const (
	blobFields = "mode object { ... on Blob { text isBinary isTruncated } }"
	dockerfile = "dockerfile"
	symlink    = 0o120000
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
	Commit *struct {
		OID string `json:"oid"`
	} `json:"commit"`
	Files map[string]*entry `json:"files"`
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
}

func readDefinitions(ctx context.Context, client *ghapi.GraphQLClient, imports []imported) []definition {
	query, variables := definitionsQuery(imports)
	answers := map[string]*repositoryAnswer{}
	failed, err := failures(client.DoWithContext(ctx, query, variables, &answers))
	out := make([]definition, len(imports))
	for i, imp := range imports {
		alias := fmt.Sprintf("r%d", i)
		switch {
		case err != nil:
			out[i].err = err
		case failed[alias] != nil:
			out[i].err = failed[alias]
		default:
			out[i] = imp.definition(answers[alias])
		}
	}
	return out
}

func (i imported) definition(a *repositoryAnswer) definition {
	switch {
	case a == nil:
		return definition{err: errors.New("GitHub gave no answer for it")}
	case a.Commit == nil:
		return definition{err: fmt.Errorf("no ref %s", i.ref.Ref)}
	}
	files := i.files()
	for _, file := range files {
		e := a.Files[file.alias]
		switch {
		case e == nil:
		case file.alias == dockerfile:
			return definition{}
		case e.Mode == symlink:
			return definition{err: fmt.Errorf("%s is a symbolic link", file.path)}
		case e.Object == nil || e.Object.Text == nil || e.Object.IsBinary || e.Object.IsTruncated:
			return definition{err: fmt.Errorf("%s is binary or too large", file.path)}
		default:
			return definition{commit: a.Commit.OID, path: file.path, text: *e.Object.Text}
		}
	}
	return definition{err: fmt.Errorf("no file %s", files[0].path)}
}

func definitionsQuery(imports []imported) (query string, variables map[string]any) {
	var params, fields strings.Builder
	variables = map[string]any{}
	for i, imp := range imports {
		variable := func(name, value string) string {
			name = fmt.Sprintf("%s%d", name, i)
			variables[name] = value
			fmt.Fprintf(&params, "$%s:String!,", name)
			return "$" + name
		}
		commit := variable("commit", imp.ref.Ref+"^{commit}")
		fmt.Fprintf(&fields, "r%d: repository(owner:%s,name:%s) { commit: object(expression:%s) { oid } files: object(expression:%s) { ... on Commit {", i,
			variable("owner", imp.ref.Owner), variable("name", imp.ref.Repo), commit, commit)
		for _, file := range imp.files() {
			fmt.Fprintf(&fields, " %s: file(path:%s) { %s }", file.alias, variable(file.alias, file.path), file.fields)
		}
		fields.WriteString(" } } }\n")
	}
	return "query(" + strings.TrimSuffix(params.String(), ",") + ") {\n" + fields.String() + "}", variables
}

func failures(err error) (map[string]error, error) {
	e, ok := errors.AsType[*ghapi.GraphQLError](err)
	if !ok || slices.ContainsFunc(e.Errors, func(item ghapi.GraphQLErrorItem) bool { return len(item.Path) == 0 }) {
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
	return append(files, candidate{alias: dockerfile, path: path.Join(i.ref.Path, "Dockerfile"), fields: "mode"})
}
