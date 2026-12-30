package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

const maxSettingsPages = 10

var strangerEvents = []string{"discussion", "discussion_comment", "issue_comment", "issues", "pull_request_target", "workflow_run"}

func environments(ctx context.Context, in analyzer.Input, doc *document.Document) ([]model.Environment, error) {
	if !slices.ContainsFunc(doc.Workflows, func(w *model.Workflow) bool {
		return slices.ContainsFunc(w.Jobs, func(j model.Job) bool {
			return j.Environment.Value != "" || j.Uses != "" && model.NamesRepository(j.Uses)
		})
	}) {
		return nil, nil
	}
	return readSetting[model.Environment](ctx, in, doc, "environments", "environments")
}

func workflowStates(ctx context.Context, in analyzer.Input, doc *document.Document) ([]model.WorkflowState, error) {
	return readSetting[model.WorkflowState](ctx, in, doc, "actions/workflows", "workflows")
}

func readSetting[T any](ctx context.Context, in analyzer.Input, doc *document.Document, path, key string) ([]T, error) {
	if in.Offline() || !slices.ContainsFunc(doc.Workflows, func(w *model.Workflow) bool {
		return slices.ContainsFunc(w.On.Events(), func(e string) bool { return slices.Contains(strangerEvents, e) })
	}) {
		return nil, nil
	}
	s, err := session(ctx, in)
	if err != nil {
		return nil, err
	}
	out := []T{}
	for page := 1; page <= maxSettingsPages; page++ {
		var answer map[string]json.RawMessage
		if err := s.REST.DoWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/%s?per_page=%d&page=%d", s.RepoPath(), path, pageSize, page), nil, &answer); err != nil {
			return nil, err
		}
		var list []T
		if err := json.Unmarshal(answer[key], &list); err != nil {
			return nil, fmt.Errorf("read the %s: %w", key, err)
		}
		out = append(out, list...)
		if len(list) < pageSize {
			return out, nil
		}
	}
	return nil, fmt.Errorf("more than %d %s", maxSettingsPages*pageSize, key)
}
