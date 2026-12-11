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

func catalogChecks() iter.Seq2[string, control.Check] {
	return func(yield func(string, control.Check) bool) {
		for _, c := range NewCatalog("").Controls {
			for _, check := range c.Checks {
				if !yield(c.Name+"."+check.Name, check) {
					return
				}
			}
		}
	}
}

func configChecks(section reflect.Type) []string {
	if section.Kind() == reflect.Pointer {
		section = section.Elem()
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
		names = append(names, c.Name)
	}
	assert.Equal(t, []string{
		"container", "protection", "pipeline", "merge_request", "project", "variables", "includes",
		"components", "functions", "actions", "secrets", "workflow", "mise",
	}, names)
	check := got.Controls[0].Checks[0]
	assert.Equal(t, "forbidden_tags", check.Name)
	assert.Equal(t, []string{"github", "gitlab"}, check.Providers)
	issue := check.Issues[0]
	assert.Equal(t, "ISSUE-102", issue.Code)
	assert.Equal(t, "https://getplumber.io/docs/cli/issues/ISSUE-102", issue.DocURL)
	assert.Equal(t, "entry", issue.Role)
	assert.Equal(t, "mutable_dependency", issue.EntryKind)
}

func TestNewCatalogReturnsNewValues(t *testing.T) {
	t.Parallel()
	got := NewCatalog("")
	got.Controls[0].Checks[0].Providers[0] = "changed"
	got.Controls[0].Checks[0].Issues[0].Severity = "changed"
	got.Controls[0].Checks[0].Name = "changed"
	want := NewCatalog("").Controls[0].Checks[0]
	assert.Equal(t, "github", want.Providers[0])
	assert.Equal(t, "medium", want.Issues[0].Severity)
	assert.Equal(t, "forbidden_tags", want.Name)
}

func TestChecksMatchConfig(t *testing.T) {
	t.Parallel()
	want := map[string][]string{"mise.presence": {"github", "gitlab"}}
	for _, check := range configChecks(reflect.TypeFor[mise.Mise]()) {
		want["mise."+check] = []string{"github", "gitlab"}
	}
	sections := []struct {
		provider string
		typ      reflect.Type
	}{
		{provider: "github", typ: reflect.TypeFor[github.Github]()},
		{provider: "gitlab", typ: reflect.TypeFor[gitlab.Gitlab]()},
	}
	for _, section := range sections {
		for topic := range section.typ.Fields() {
			for _, check := range configChecks(topic.Type) {
				name := jsonName(topic) + "." + check
				want[name] = append(want[name], section.provider)
			}
		}
	}
	got := map[string][]string{}
	for name, check := range catalogChecks() {
		assert.NotContains(t, got, name, "the catalog lists a check once")
		got[name] = check.Providers
	}
	assert.Equal(t, want, got)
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
	notKeys := regexp.MustCompile(`^(github\.(com|event|head_ref|run_id)|gitlab\.com|mise\.(lock|toml|local|jdx)|actions\.lock)`)
	sections := []string{"github", "gitlab"}
	var controls []string
	for _, c := range NewCatalog("").Controls {
		controls = append(controls, c.Name)
	}
	dotted := regexp.MustCompile(`[a-z_]+(?:\.[a-z_]+)+`)
	for _, check := range catalogChecks() {
		for _, issue := range check.Issues {
			for _, key := range dotted.FindAllString(issue.Description+" "+issue.Remediation, -1) {
				path := strings.Split(key, ".")
				if notKeys.MatchString(key) || !slices.Contains(slices.Concat(sections, controls), path[0]) || hasKey(root, path) {
					continue
				}
				assert.Contains(t, issue.Remediation, "in the github or gitlab section", "%s: .plumber.yaml has no %s", issue.Code, key)
				for _, provider := range check.Providers {
					assert.True(t, hasKey(root, append([]string{provider}, path...)), "%s: .plumber.yaml has no %s.%s", issue.Code, provider, key)
				}
			}
		}
	}
}

func TestIDsAreFrozen(t *testing.T) {
	t.Parallel()
	want := map[string]string{
		"container":     "CTRL-100",
		"variables":     "CTRL-200",
		"secrets":       "CTRL-300",
		"pipeline":      "CTRL-400",
		"protection":    "CTRL-500",
		"project":       "CTRL-600",
		"actions":       "CTRL-700",
		"workflow":      "CTRL-800",
		"merge_request": "CTRL-900",
		"mise":          "CTRL-1000",
		"includes":      "CTRL-1100",
		"components":    "CTRL-1200",
		"functions":     "CTRL-1300",
	}
	got := map[string]string{}
	for _, c := range NewCatalog("").Controls {
		got[c.Name] = c.ID
	}
	assert.Equal(t, want, got, "an id never changes or gets another meaning")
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
	for _, check := range catalogChecks() {
		for _, issue := range check.Issues {
			assert.NotContains(t, got, issue.Code, "a code belongs to one check")
			got[issue.Code] = issue.Severity
		}
	}
	assert.Equal(t, want, got, "a code never changes or gets another meaning")
}

func TestEveryTextIsSet(t *testing.T) {
	t.Parallel()
	for _, c := range NewCatalog("").Controls {
		assert.NotEmpty(t, c.Description, c.Name)
	}
	for name, check := range catalogChecks() {
		assert.NotEmpty(t, check.Title, name)
		assert.NotEmpty(t, check.Description, name)
		assert.NotEmpty(t, check.Providers, name)
		assert.NotEmpty(t, check.Issues, name)
		assert.Contains(t, []string{"", "premium", "ultimate"}, check.RequiresTier, name)
		for _, issue := range check.Issues {
			assert.NotEmpty(t, issue.Title, issue.Code)
			assert.NotEmpty(t, issue.Description, issue.Code)
			assert.NotEmpty(t, issue.Remediation, issue.Code)
			assert.Contains(t, []string{"low", "medium", "high", "critical"}, issue.Severity, issue.Code)
			assert.Contains(t, []string{"entry", "privilege", "gate", "hygiene"}, issue.Role, issue.Code)
			assert.True(t, issue.EntryKind == "" || issue.Role == "entry", issue.Code)
		}
	}
}

func TestTextsNameV1Keys(t *testing.T) {
	t.Parallel()
	camelCase := regexp.MustCompile(`\b[a-z]+[A-Z]\w*`)
	allowed := []string{"toJSON", "toJson", "vX", "pinnedVia"}
	for name, check := range catalogChecks() {
		texts := []string{check.Title, check.Description}
		for _, issue := range check.Issues {
			texts = append(texts, issue.Title, issue.Description, issue.Remediation)
		}
		for _, text := range texts {
			assert.Subset(t, allowed, camelCase.FindAllString(text, -1), "%s names a v0 key", name)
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
