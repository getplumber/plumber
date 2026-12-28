package config

import (
	"iter"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/pkg/config/control"
	"github.com/getplumber/plumber/v1/pkg/config/github"
	"github.com/getplumber/plumber/v1/pkg/config/gitlab"
	"github.com/getplumber/plumber/v1/pkg/config/mise"
)

func catalogIssues() iter.Seq2[string, control.Issue] {
	return func(yield func(string, control.Issue) bool) {
		for _, c := range NewCatalog("").Controls {
			for _, issue := range c.Issues {
				if !yield(c.Path(), issue) {
					return
				}
			}
		}
	}
}

func settingBlocks(section reflect.Type) []string {
	if section.Kind() == reflect.Pointer {
		section = section.Elem()
	}
	if section.Kind() != reflect.Struct {
		return nil
	}
	var names []string
	for field := range section.Fields() {
		if field.Anonymous || field.Type.Kind() != reflect.Struct {
			continue
		}
		if _, ok := field.Type.FieldByName("Enabled"); ok {
			names = append(names, jsonName(field))
		}
	}
	return names
}

func TestNewCatalog(t *testing.T) {
	t.Parallel()
	got := NewCatalog("1.2.3")
	assert.Equal(t, 2, got.Version)
	assert.Equal(t, "1.2.3", got.CLIVersion)
	var names []string
	for _, c := range got.Controls {
		names = append(names, c.Path())
	}
	assert.Equal(t, []string{
		"github.workflow.container", "github.workflow.services", "github.workflow.env", "github.workflow.run", "github.workflow.jobs",
		"github.workflow.runners", "github.workflow.uses", "github.workflow.secrets", "github.workflow.triggers",
		"github.workflow.permissions", "github.workflow.syntax", "github.repository.protection",
		"gitlab.ci.image", "gitlab.ci.services", "gitlab.ci.script", "gitlab.ci.variables", "gitlab.ci.jobs", "gitlab.ci.runners",
		"gitlab.ci.include", "gitlab.ci.run", "gitlab.project.protection", "gitlab.project.merge_request",
		"gitlab.project.members", "gitlab.project.security_policy", "gitlab.project.variables",
		"mise.config", "mise.lockfile", "mise.versions", "mise.sources", "mise.tasks",
	}, names, "a control is identified by its path")
	issue := got.Controls[0].Issues[0]
	assert.Equal(t, "ISSUE-102", issue.Code)
	assert.Equal(t, "forbidden_tags", issue.Setting)
	assert.Equal(t, "https://getplumber.io/docs/cli/issues/ISSUE-102", issue.DocURL)
	assert.Equal(t, "entry", issue.Role)
	assert.Equal(t, "mutable_dependency", issue.EntryKind)
}

func TestNewCatalogReturnsNewValues(t *testing.T) {
	t.Parallel()
	got := NewCatalog("")
	got.Controls[0].Issues[0].Severity = "changed"
	want := NewCatalog("").Controls[0].Issues[0]
	assert.Equal(t, "medium", want.Severity)
}

func TestIssuesMatchSettings(t *testing.T) {
	t.Parallel()
	var want []string
	for ctl := range reflect.TypeFor[mise.Mise]().Fields() {
		if ctl.Anonymous || ctl.Type.Kind() != reflect.Struct {
			continue
		}
		for _, setting := range settingBlocks(ctl.Type) {
			want = append(want, "mise."+jsonName(ctl)+"."+setting)
		}
	}
	for block, typ := range map[string]reflect.Type{"github": reflect.TypeFor[github.Github](), "gitlab": reflect.TypeFor[gitlab.Gitlab]()} {
		for group := range typ.Fields() {
			for ctl := range group.Type.Fields() {
				for _, setting := range settingBlocks(ctl.Type) {
					want = append(want, block+"."+jsonName(group)+"."+jsonName(ctl)+"."+setting)
				}
			}
		}
	}
	var got []string
	for name, issue := range catalogIssues() {
		got = append(got, name+"."+issue.Setting)
	}
	slices.Sort(got)
	assert.ElementsMatch(t, want, slices.Compact(got))
}

func jsonName(field reflect.StructField) string {
	name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
	return name
}

func hasKey(typ reflect.Type, path []string) bool {
	if len(path) == 0 {
		return true
	}
	if typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if typ.Kind() != reflect.Struct {
		return false
	}
	for _, field := range reflect.VisibleFields(typ) {
		if !field.Anonymous && jsonName(field) == path[0] {
			return hasKey(field.Type, path[1:])
		}
	}
	return false
}

func TestTextsNameKeysByTheirPath(t *testing.T) {
	t.Parallel()
	root := reflect.TypeFor[Config]()
	notKeys := regexp.MustCompile(`^(github\.(com|event|head_ref|run_id)|gitlab\.com|mise\.(lock|toml|local|jdx)|config\.local\.toml|tasks\.lint|actions\.lock|ci\.yml)(\W|$)`)
	blocks := []string{"github", "gitlab", "mise"}
	for _, c := range NewCatalog("").Controls {
		blocks = append(blocks, strings.Split(c.Name, ".")...)
	}
	dotted := regexp.MustCompile(`[a-z_]+(?:\.[a-z_]+)+`)
	for _, issue := range catalogIssues() {
		for _, key := range dotted.FindAllString(issue.Description+" "+issue.Remediation+" "+issue.NestedRemediation, -1) {
			path := strings.Split(key, ".")
			if notKeys.MatchString(key) || !slices.Contains(blocks, path[0]) {
				continue
			}
			assert.True(t, hasKey(root, path), "%s: .plumber.yaml has no %s", issue.Code, key)
		}
	}
}

func TestCodesAreFrozen(t *testing.T) {
	t.Parallel()
	want := map[string]string{
		"ISSUE-101":  "high",
		"ISSUE-102":  "medium",
		"ISSUE-103":  "high",
		"ISSUE-201":  "medium",
		"ISSUE-202":  "medium",
		"ISSUE-203":  "critical",
		"ISSUE-204":  "medium",
		"ISSUE-205":  "high",
		"ISSUE-207":  "critical",
		"ISSUE-209":  "high",
		"ISSUE-302":  "high",
		"ISSUE-307":  "low",
		"ISSUE-309":  "critical",
		"ISSUE-310":  "high",
		"ISSUE-401":  "medium",
		"ISSUE-402":  "medium",
		"ISSUE-403":  "low",
		"ISSUE-404":  "medium",
		"ISSUE-405":  "high",
		"ISSUE-406":  "medium",
		"ISSUE-408":  "high",
		"ISSUE-409":  "medium",
		"ISSUE-410":  "critical",
		"ISSUE-411":  "high",
		"ISSUE-412":  "high",
		"ISSUE-413":  "high",
		"ISSUE-414":  "high",
		"ISSUE-415":  "high",
		"ISSUE-417":  "high",
		"ISSUE-423":  "low",
		"ISSUE-501":  "critical",
		"ISSUE-502":  "high",
		"ISSUE-503":  "high",
		"ISSUE-504":  "high",
		"ISSUE-505":  "high",
		"ISSUE-506":  "medium",
		"ISSUE-507":  "medium",
		"ISSUE-510":  "critical",
		"ISSUE-511":  "high",
		"ISSUE-512":  "high",
		"ISSUE-601":  "critical",
		"ISSUE-701":  "high",
		"ISSUE-702":  "high",
		"ISSUE-703":  "critical",
		"ISSUE-705":  "high",
		"ISSUE-707":  "critical",
		"ISSUE-713":  "high",
		"ISSUE-714":  "high",
		"ISSUE-715":  "critical",
		"ISSUE-716":  "low",
		"ISSUE-718":  "medium",
		"ISSUE-801":  "medium",
		"ISSUE-802":  "critical",
		"ISSUE-803":  "high",
		"ISSUE-804":  "critical",
		"ISSUE-1001": "high",
		"ISSUE-1002": "high",
		"ISSUE-1003": "high",
		"ISSUE-1004": "high",
		"ISSUE-1005": "medium",
		"ISSUE-1006": "medium",
		"ISSUE-1007": "low",
		"ISSUE-1008": "low",
		"ISSUE-1009": "medium",
		"ISSUE-1010": "medium",
		"ISSUE-1011": "high",
		"ISSUE-1012": "high",
		"ISSUE-1013": "high",
		"ISSUE-1014": "high",
		"ISSUE-1015": "high",
		"ISSUE-1016": "medium",
		"ISSUE-1017": "medium",
		"ISSUE-1018": "high",
		"ISSUE-1019": "high",
	}
	got := map[string]string{}
	for _, issue := range catalogIssues() {
		if severity, ok := got[issue.Code]; ok {
			assert.Equal(t, severity, issue.Severity, "%s has one severity", issue.Code)
		}
		got[issue.Code] = issue.Severity
	}
	assert.Equal(t, want, got, "a code never changes or gets another meaning")
}

func TestEveryTextIsSet(t *testing.T) {
	t.Parallel()
	for _, c := range NewCatalog("").Controls {
		assert.NotEmpty(t, c.Description, c.Path())
	}
	for _, issue := range catalogIssues() {
		assert.NotEmpty(t, issue.Title, issue.Code)
		assert.NotEmpty(t, issue.Description, issue.Code)
		assert.NotEmpty(t, issue.Remediation, issue.Code)
		assert.Contains(t, []string{"", "premium", "ultimate"}, issue.RequiresTier, issue.Code)
		assert.Contains(t, []string{"low", "medium", "high", "critical"}, issue.Severity, issue.Code)
		assert.Contains(t, []string{"entry", "privilege", "gate", "hygiene"}, issue.Role, issue.Code)
		assert.True(t, issue.EntryKind == "" || issue.Role == "entry", issue.Code)
	}
}

func TestNestedRemediation(t *testing.T) {
	t.Parallel()
	var got []string
	for _, issue := range catalogIssues() {
		if issue.NestedRemediation != "" {
			got = append(got, issue.Code)
		}
	}
	assert.ElementsMatch(t, []string{
		"ISSUE-402", "ISSUE-402", "ISSUE-701", "ISSUE-702", "ISSUE-703", "ISSUE-707", "ISSUE-713", "ISSUE-714", "ISSUE-715", "ISSUE-716",
	}, got, "the codes a nested action can raise")
}

func TestTextsNameV1Keys(t *testing.T) {
	t.Parallel()
	camelCase := regexp.MustCompile(`\b[a-z]+[A-Z]\w*`)
	allowed := []string{"toJSON", "toJson", "vX", "pinnedVia"}
	for _, issue := range catalogIssues() {
		for _, text := range []string{issue.Title, issue.Description, issue.Remediation, issue.NestedRemediation} {
			assert.Subset(t, allowed, camelCase.FindAllString(text, -1), "%s names a v0 key", issue.Code)
		}
	}
}

func TestLookupIssue(t *testing.T) {
	t.Parallel()
	type want struct {
		severity string
		ok       bool
	}
	tests := []struct {
		name string
		code string
		want want
	}{
		{name: "known", code: "ISSUE-102", want: want{severity: "medium", ok: true}},
		{name: "unknown", code: "ISSUE-999"},
		{name: "benched", code: "ISSUE-708"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := LookupIssue(tt.code)
			assert.Equal(t, tt.want, want{severity: got.Severity, ok: ok})
		})
	}
}
