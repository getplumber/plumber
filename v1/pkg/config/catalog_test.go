package config

import (
	"encoding/json"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/pkg/config/control"
	"github.com/getplumber/plumber/v1/pkg/config/github"
	"github.com/getplumber/plumber/v1/pkg/config/gitlab"
	"github.com/getplumber/plumber/v1/pkg/config/mise"
)

func checkNames(c control.Control) []string {
	var names []string
	for _, check := range c.Checks {
		names = append(names, check.Name)
	}
	return names
}

func configChecks(t *testing.T, section any) []string {
	t.Helper()
	data, err := json.Marshal(section)
	require.NoError(t, err)
	var keys map[string]any
	require.NoError(t, json.Unmarshal(data, &keys))
	var names []string
	for key, value := range keys {
		if block, ok := value.(map[string]any); ok && block["enabled"] != nil {
			names = append(names, key)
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
	assert.Equal(t, "CTRL-102", check.ID)
	assert.Equal(t, "forbidden_tags", check.Name)
	assert.Equal(t, []string{"github", "gitlab"}, check.Providers)
	issue := check.Issues[0]
	assert.Equal(t, "ISSUE-102", issue.Code)
	assert.Equal(t, "https://getplumber.io/docs/cli/issues/ISSUE-102", issue.DocURL)
	assert.Equal(t, "entry", issue.Role)
	assert.Equal(t, "mutable_dependency", issue.EntryKind)
}

func TestNewCatalogMergesProviders(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		want []string
	}{
		{name: "container.forbidden_tags", want: []string{"github", "gitlab"}},
		{name: "container.authorized_sources", want: []string{"gitlab"}},
		{name: "actions.archived", want: []string{"github"}},
		{name: "mise.lockfile", want: []string{"github", "gitlab"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got [][]string
			for _, c := range NewCatalog("").Controls {
				for _, check := range c.Checks {
					if c.Name+"."+check.Name == tt.name {
						got = append(got, check.Providers)
					}
				}
			}
			assert.Equal(t, [][]string{tt.want}, got, "the catalog lists a check once, with its providers")
		})
	}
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
	tests := []struct {
		provider string
		section  any
	}{
		{provider: "github", section: github.Default()},
		{provider: "gitlab", section: gitlab.Default()},
	}
	for _, tt := range tests {
		t.Run(tt.provider, func(t *testing.T) {
			t.Parallel()
			data, err := json.Marshal(tt.section)
			require.NoError(t, err)
			var topics map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(data, &topics))
			var want, got []string
			for topic, section := range topics {
				for _, check := range configChecks(t, section) {
					want = append(want, topic+"."+check)
				}
			}
			for _, c := range NewCatalog("").Controls {
				for _, check := range c.Checks {
					if c.Name != "mise" && slices.Contains(check.Providers, tt.provider) {
						got = append(got, c.Name+"."+check.Name)
					}
				}
			}
			assert.ElementsMatch(t, want, got)
		})
	}
}

func TestMiseChecksMatchConfig(t *testing.T) {
	t.Parallel()
	want := []string{"presence"}
	for field := range reflect.TypeFor[mise.Mise]().Fields() {
		if field.Type.Kind() != reflect.Struct || field.Anonymous {
			continue
		}
		if _, ok := field.Type.FieldByName("Enabled"); ok {
			want = append(want, jsonName(field))
		}
	}
	assert.ElementsMatch(t, want, checkNames(mise.Control()))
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
	for _, c := range NewCatalog("").Controls {
		for _, check := range c.Checks {
			for _, issue := range check.Issues {
				for _, key := range dotted.FindAllString(issue.Description+" "+issue.Remediation, -1) {
					path := strings.Split(key, ".")
					if notKeys.MatchString(key) || !slices.Contains(slices.Concat(sections, controls), path[0]) {
						continue
					}
					if len(check.Providers) == 1 || c.Name == "mise" || slices.Contains(sections, path[0]) {
						assert.True(t, hasKey(root, path), "%s: .plumber.yaml has no %s", issue.Code, key)
						continue
					}
					assert.Contains(t, issue.Remediation, "in the github or gitlab section", "%s: %s needs its section", issue.Code, key)
					for _, section := range sections {
						assert.True(t, hasKey(root, append([]string{section}, path...)), "%s: .plumber.yaml has no %s.%s", issue.Code, section, key)
					}
				}
			}
		}
	}
}

func TestIDsAreFrozen(t *testing.T) {
	t.Parallel()
	want := map[string]string{
		"container.forbidden_tags":           "CTRL-102",
		"container.authorized_sources":       "CTRL-101",
		"protection.branches":                "CTRL-501",
		"protection.tags":                    "CTRL-510",
		"pipeline.colliding_refs":            "CTRL-402",
		"pipeline.debug_trace":               "CTRL-203",
		"pipeline.unverified_scripts":        "CTRL-411",
		"pipeline.docker_in_docker":          "CTRL-412",
		"pipeline.weakened_security_jobs":    "CTRL-410",
		"pipeline.authorized_runners":        "CTRL-511",
		"pipeline.hardcoded_jobs":            "CTRL-401",
		"pipeline.overridden_variables":      "CTRL-205",
		"pipeline.unsafe_variable_expansion": "CTRL-204",
		"pipeline.required_components":       "CTRL-408",
		"pipeline.required_templates":        "CTRL-405",
		"merge_request.minimum_approvals":    "CTRL-502",
		"merge_request.approval_coverage":    "CTRL-504",
		"merge_request.approval_settings":    "CTRL-503",
		"merge_request.merge_settings":       "CTRL-506",
		"project.member_quota":               "CTRL-507",
		"project.security_policy_source":     "CTRL-601",
		"variables.protected":                "CTRL-201",
		"variables.masked":                   "CTRL-202",
		"includes.outdated":                  "CTRL-403",
		"includes.forbidden_versions":        "CTRL-404",
		"components.authorized_sources":      "CTRL-414",
		"functions.authorized_sources":       "CTRL-415",
		"actions.pinned_by_sha":              "CTRL-701",
		"actions.authorized_sources":         "CTRL-713",
		"actions.archived":                   "CTRL-702",
		"actions.missing_refs":               "CTRL-707",
		"actions.known_cves":                 "CTRL-703",
		"actions.mutable_remote_code":        "CTRL-714",
		"secrets.persisted_credentials":      "CTRL-307",
		"secrets.inherited_secrets":          "CTRL-302",
		"secrets.exported_context":           "CTRL-309",
		"workflow.script_injection":          "CTRL-207",
		"workflow.env_injection":             "CTRL-209",
		"workflow.dangerous_triggers":        "CTRL-802",
		"workflow.untrusted_checkout":        "CTRL-804",
		"workflow.untrusted_cache_writes":    "CTRL-705",
		"workflow.missing_permissions":       "CTRL-801",
		"workflow.write_all_permissions":     "CTRL-803",
		"workflow.required_actions":          "CTRL-417",
		"workflow.invalid_workflows":         "CTRL-423",
		"mise.lockfile":                      "CTRL-1001",
		"mise.versions":                      "CTRL-1001",
		"mise.sources":                       "CTRL-1001",
		"mise.tasks":                         "CTRL-1001",
		"mise.presence":                      "CTRL-1001",
	}
	got := map[string]string{}
	for _, c := range NewCatalog("").Controls {
		for _, check := range c.Checks {
			got[c.Name+"."+check.Name] = check.ID
		}
	}
	assert.Equal(t, want, got, "an id never changes: the platform keys its data on it")
	uses := map[string]int{}
	for _, id := range got {
		uses[id]++
	}
	delete(uses, "CTRL-1001")
	for id, n := range uses {
		assert.Equal(t, 1, n, "%s is used by %d checks", id, n)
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
	for _, c := range NewCatalog("").Controls {
		for _, check := range c.Checks {
			for _, issue := range check.Issues {
				assert.NotContains(t, got, issue.Code, "a code belongs to one check")
				got[issue.Code] = issue.Severity
			}
		}
	}
	assert.Equal(t, want, got, "a code never changes or gets another meaning")
}

func TestEveryTextIsSet(t *testing.T) {
	t.Parallel()
	for _, c := range NewCatalog("").Controls {
		assert.NotEmpty(t, c.Description, c.Name)
		for _, check := range c.Checks {
			name := c.Name + "." + check.Name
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
}

func TestTextsNameV1Keys(t *testing.T) {
	t.Parallel()
	camelCase := regexp.MustCompile(`\b[a-z]+[A-Z]\w*`)
	allowed := []string{"toJSON", "toJson", "vX", "pinnedVia"}
	for _, c := range NewCatalog("").Controls {
		for _, check := range c.Checks {
			texts := []string{check.Title, check.Description}
			for _, issue := range check.Issues {
				texts = append(texts, issue.Title, issue.Description, issue.Remediation)
			}
			for _, text := range texts {
				assert.Subset(t, allowed, camelCase.FindAllString(text, -1), "%s.%s names a v0 key", c.Name, check.Name)
			}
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
