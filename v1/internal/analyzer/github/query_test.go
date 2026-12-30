package github

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"slices"
	"testing"

	ghapi "github.com/cli/go-gh/v2/pkg/api"
	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

func TestDefinitionsQuery(t *testing.T) {
	t.Parallel()
	type want struct {
		query     string
		variables map[string]any
	}
	tests := []struct {
		name    string
		imports []imported
		want    want
	}{
		{
			name: "an action and a workflow, every value in a variable",
			imports: []imported{
				{ref: model.Reference{Owner: "acme", Repo: "a", Path: "sub", Ref: "v1"}},
				{ref: model.Reference{Owner: "acme", Repo: "b", Path: "w.yml", Ref: "v2"}, workflow: true},
			},
			want: want{
				query: "query($commit0:String!,$owner0:String!,$name0:String!,$file_yml0:String!,$file_yaml0:String!,$dockerfile0:String!," +
					"$commit1:String!,$owner1:String!,$name1:String!,$file1:String!) {\n" +
					"r0: repository(owner:$owner0,name:$name0) { commit: object(expression:$commit0) { oid } files: object(expression:$commit0) { ... on Commit {" +
					" file_yml: file(path:$file_yml0) { " + blobFields + " } file_yaml: file(path:$file_yaml0) { " + blobFields + " }" +
					" dockerfile: file(path:$dockerfile0) { mode } } } }\n" +
					"r1: repository(owner:$owner1,name:$name1) { commit: object(expression:$commit1) { oid } files: object(expression:$commit1) { ... on Commit {" +
					" file: file(path:$file1) { " + blobFields + " } } } }\n}",
				variables: map[string]any{
					"owner0": "acme", "name0": "a", "commit0": "v1^{commit}",
					"file_yml0": "sub/action.yml", "file_yaml0": "sub/action.yaml", "dockerfile0": "sub/Dockerfile",
					"owner1": "acme", "name1": "b", "commit1": "v2^{commit}", "file1": "w.yml",
				},
			},
		},
		{
			name: "what the checks ask about the repository and the ref",
			imports: []imported{{
				ref: model.Reference{Owner: "acme", Repo: "b", Path: "w.yml", Ref: "v2"}, workflow: true,
				asks: asks{repository: true, revision: true, immutable: true, advisories: true},
			}},
			want: want{
				query: "query($commit0:String!,$owner0:String!,$name0:String!,$file0:String!,$tag0:String!,$branch0:String!,$ref0:String!,$package0:String!) {\n" +
					"r0: repository(owner:$owner0,name:$name0) { commit: object(expression:$commit0) { oid } files: object(expression:$commit0) { ... on Commit {" +
					" file: file(path:$file0) { " + blobFields + " } } } isArchived stargazerCount" +
					" tag: ref(qualifiedName:$tag0) { target { " + objectFields + " } } branch: ref(qualifiedName:$branch0) { target { oid } }" +
					" object(expression:$ref0) { __typename } release(tagName:$ref0) { immutable } }\n" +
					"a0: securityVulnerabilities(ecosystem:ACTIONS,package:$package0,first:100) { nodes { " + vulnerabilityFields + " } }\n}",
				variables: map[string]any{
					"owner0": "acme", "name0": "b", "commit0": "v2^{commit}", "file0": "w.yml",
					"tag0": "refs/tags/v2", "branch0": "refs/heads/v2", "ref0": "v2", "package0": "acme/b",
				},
			},
		},
		{
			name: "a ref, on a server that has no immutable release",
			imports: []imported{{
				ref: model.Reference{Owner: "acme", Repo: "b", Path: "w.yml", Ref: "v2"}, workflow: true, asks: asks{revision: true},
			}},
			want: want{
				query: "query($commit0:String!,$owner0:String!,$name0:String!,$file0:String!,$tag0:String!,$branch0:String!,$ref0:String!) {\n" +
					"r0: repository(owner:$owner0,name:$name0) { commit: object(expression:$commit0) { oid } files: object(expression:$commit0) { ... on Commit {" +
					" file: file(path:$file0) { " + blobFields + " } } }" +
					" tag: ref(qualifiedName:$tag0) { target { " + objectFields + " } } branch: ref(qualifiedName:$branch0) { target { oid } }" +
					" object(expression:$ref0) { __typename } }\n}",
				variables: map[string]any{
					"owner0": "acme", "name0": "b", "commit0": "v2^{commit}", "file0": "w.yml",
					"tag0": "refs/tags/v2", "branch0": "refs/heads/v2", "ref0": "v2",
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := definitionsQuery(tt.imports)
			assert.Equal(t, tt.want.query, got.query())
			assert.Equal(t, tt.want.variables, got.variables)
		})
	}
}

func TestInHalves(t *testing.T) {
	t.Parallel()
	gone := &ghapi.HTTPError{StatusCode: http.StatusBadGateway}
	type want struct {
		answered []int
		lost     []int
		calls    int
	}
	tests := []struct {
		name  string
		items int
		err   func(part []int) error
		want  want
	}{
		{name: "an answer", items: 4, err: func([]int) error { return nil }, want: want{answered: []int{0, 1, 2, 3}, calls: 1}},
		{name: "an error that another try doesn't change", items: 4, err: func([]int) error { return errors.New("boom") }, want: want{answered: []int{0, 1, 2, 3}, calls: 1}},
		{
			name: "one item GitHub can't answer", items: 4,
			err: func(part []int) error {
				if slices.Contains(part, 1) {
					return gone
				}
				return nil
			},
			want: want{answered: []int{0, 2, 3}, lost: []int{1}, calls: 5},
		},
		{
			name: "GitHub is down: it stops after three items", items: 8,
			err:  func([]int) error { return gone },
			want: want{lost: []int{0, 1, 2, 3, 4, 5, 6, 7}, calls: 7},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var items, answered, lost []int
			for i := range tt.items {
				items = append(items, i)
			}
			calls := 0
			inHalves(items, func(part []int) error {
				calls++
				err := tt.err(part)
				if !unfinished(err) {
					answered = append(answered, part...)
				}
				return err
			}, func(part []int, _ error) { lost = append(lost, part...) })
			assert.Equal(t, tt.want.answered, answered)
			assert.Equal(t, tt.want.lost, lost)
			assert.Equal(t, tt.want.calls, calls)
		})
	}
}

func TestAnswersOf(t *testing.T) {
	t.Parallel()
	answer := &repositoryAnswer{StargazerCount: 1}
	type want struct {
		answer *repositoryAnswer
		error  assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		got  answers[repositoryAnswer]
		want want
	}{
		{name: "an answer", got: answers[repositoryAnswer]{found: map[string]*repositoryAnswer{"r0": answer}}, want: want{answer: answer, error: assert.NoError}},
		{name: "none", want: want{error: errorContains("GitHub gave no answer")}},
		{name: "a failure of its own", got: answers[repositoryAnswer]{failed: map[string]error{"r0": errors.New("gone")}}, want: want{error: errorContains("gone")}},
		{name: "a failed call", got: answers[repositoryAnswer]{err: errors.New("boom")}, want: want{error: errorContains("boom")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := tt.got.of("r0")
			tt.want.error(t, err)
			assert.Same(t, tt.want.answer, got)
		})
	}
}

func TestUnfinished(t *testing.T) {
	t.Parallel()
	type want struct {
		unfinished bool
	}
	tests := []struct {
		name string
		err  error
		want want
	}{
		{name: "no error"},
		{name: "a gateway timeout", err: &ghapi.HTTPError{StatusCode: http.StatusGatewayTimeout}, want: want{unfinished: true}},
		{name: "a refusal", err: &ghapi.HTTPError{StatusCode: http.StatusForbidden}},
		{name: "no answer in time", err: fmt.Errorf("post: %w", os.ErrDeadlineExceeded), want: want{unfinished: true}},
		{name: "a timeout GitHub answers", err: &ghapi.GraphQLError{Errors: []ghapi.GraphQLErrorItem{{Message: "Something went wrong while executing your query. This may be a timeout."}}}, want: want{unfinished: true}},
		{name: "a rate limit", err: &ghapi.GraphQLError{Errors: []ghapi.GraphQLErrorItem{{Type: "RATE_LIMITED", Message: "API rate limit exceeded"}}}},
		{name: "another error", err: errors.New("boom")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.unfinished, unfinished(tt.err))
		})
	}
}

func TestFailures(t *testing.T) {
	t.Parallel()
	item := ghapi.GraphQLErrorItem{Type: "NOT_FOUND", Path: []any{"r1"}}
	schema := &ghapi.GraphQLError{Errors: []ghapi.GraphQLErrorItem{{Path: []any{"query", "r0", "release", "immutable"}, Message: "Field 'immutable' doesn't exist on type 'Release'"}}}
	whole := &ghapi.GraphQLError{Errors: []ghapi.GraphQLErrorItem{item, {Type: "RATE_LIMITED"}}}
	boom := errors.New("boom")
	type want struct {
		failed map[string]error
		error  error
	}
	tests := []struct {
		name string
		err  error
		want want
	}{
		{name: "no error"},
		{name: "one import", err: &ghapi.GraphQLError{Errors: []ghapi.GraphQLErrorItem{item}}, want: want{
			failed: map[string]error{"r1": &ghapi.GraphQLError{Errors: []ghapi.GraphQLErrorItem{item}}},
		}},
		{name: "a file that isn't there", err: &ghapi.GraphQLError{Errors: []ghapi.GraphQLErrorItem{{Type: "NOT_FOUND", Path: []any{"r1", "files", "file_yaml"}}}}, want: want{
			failed: map[string]error{},
		}},
		{name: "a field the server doesn't have", err: schema, want: want{error: schema}},
		{name: "the whole query", err: whole, want: want{error: whole}},
		{name: "the call", err: boom, want: want{error: boom}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			failed, err := failures(tt.err)
			assert.Equal(t, tt.want.failed, failed)
			assert.Equal(t, tt.want.error, err)
		})
	}
}

func TestImportedDefinition(t *testing.T) {
	t.Parallel()
	text := "runs: {}"
	imp := imported{ref: model.Reference{Owner: "acme", Repo: "a", Ref: "v1"}}
	answered := func(files map[string]*entry) *repositoryAnswer {
		return &repositoryAnswer{Files: files, Commit: &model.GitObject{OID: "abc"}}
	}
	type want struct {
		definition definition
	}
	tests := []struct {
		name   string
		answer *repositoryAnswer
		want   want
	}{
		{name: "no ref", answer: &repositoryAnswer{}, want: want{definition: definition{err: errors.New("no ref v1")}}},
		{
			name:   "action.yaml",
			answer: answered(map[string]*entry{"file_yaml": {Object: &blob{Text: &text}}}),
			want:   want{definition: definition{commit: "abc", path: "action.yaml", text: text}},
		},
		{
			name:   "truncated",
			answer: answered(map[string]*entry{"file_yml": {Object: &blob{Text: &text, IsTruncated: true}}}),
			want:   want{definition: definition{err: errors.New("action.yml is binary or too large")}},
		},
		{
			name:   "symbolic link",
			answer: answered(map[string]*entry{"file_yml": {Mode: symlink, Object: &blob{Text: &text}}}),
			want:   want{definition: definition{err: errors.New("action.yml is a symbolic link")}},
		},
		{name: "Dockerfile alone", answer: answered(map[string]*entry{dockerfile: {}}), want: want{definition: definition{commit: "abc"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := imp.definition(tt.answer)
			assert.Equal(t, tt.want.definition.commit, got.commit)
			assert.Equal(t, tt.want.definition.path, got.path)
			assert.Equal(t, tt.want.definition.text, got.text)
			if tt.want.definition.err == nil {
				assert.NoError(t, got.err)
			} else {
				assert.EqualError(t, got.err, tt.want.definition.err.Error())
			}
		})
	}
}

func TestAttemptsDo(t *testing.T) {
	t.Parallel()
	type want struct {
		asked int
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		err  error
		want want
	}{
		{name: "every read answers", want: want{asked: 5, error: assert.NoError}},
		{name: "a missing file is an answer", err: fs.ErrNotExist, want: want{asked: 5, error: assert.Error}},
		{name: "no answer: the rest isn't asked", err: context.DeadlineExceeded, want: want{asked: maxLostAlone, error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var a attempts
			asked := 0
			for range 5 {
				tt.want.error(t, a.do(func() error {
					asked++
					return tt.err
				}))
			}
			assert.Equal(t, tt.want.asked, asked)
		})
	}
}
