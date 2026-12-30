package builtin

import (
	"iter"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/catalog"
	"github.com/getplumber/plumber/v1/internal/config"
	"github.com/getplumber/plumber/v1/internal/config/github"
	"github.com/getplumber/plumber/v1/internal/config/gitlab"
	"github.com/getplumber/plumber/v1/internal/config/mise"
)

func catalogIssues() iter.Seq2[string, catalog.Issue] {
	return func(yield func(string, catalog.Issue) bool) {
		for _, c := range New("").Controls {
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

func TestNew(t *testing.T) {
	t.Parallel()
	got := New("1.2.3")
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
		"gitlab.ci.image", "gitlab.ci.services", "gitlab.ci.cache", "gitlab.ci.script", "gitlab.ci.variables", "gitlab.ci.jobs", "gitlab.ci.runners",
		"gitlab.ci.include", "gitlab.ci.run", "gitlab.project.protection", "gitlab.project.merge_request",
		"gitlab.project.members", "gitlab.project.security_policy", "gitlab.project.variables", "gitlab.project.cache",
		"mise.config", "mise.lockfile", "mise.versions", "mise.sources", "mise.tasks",
	}, names, "a control is identified by its path")
	issue := got.Controls[0].Issues[0]
	assert.Equal(t, "GH-WORKFLOW-CONTAINER-1", issue.Code)
	assert.Equal(t, "ISSUE-102", issue.OldCode)
	assert.Equal(t, "forbidden_tags", issue.Setting)
	assert.Equal(t, "https://getplumber.io/docs/cli/issues/GH-WORKFLOW-CONTAINER-1", issue.DocURL)
}

func TestNewReturnsNewValues(t *testing.T) {
	t.Parallel()
	got := New("")
	got.Controls[0].Issues[0].Severity = "changed"
	want := New("").Controls[0].Issues[0]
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

func TestChecksAreDocumented(t *testing.T) {
	t.Parallel()
	page, err := os.ReadFile("../../../docs/config-reference.md")
	require.NoError(t, err)
	for name, issue := range catalogIssues() {
		assert.Contains(t, string(page), "\n#### `"+name+"."+issue.Setting+"`\n", "docs/config-reference.md has no section for the check")
	}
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
	root := reflect.TypeFor[config.Config]()
	notKeys := regexp.MustCompile(`^(github\.(com|event|head_ref|run_id)|gitlab\.com|mise\.(lock|toml|local|jdx)|config\.local\.toml|tasks\.lint|actions\.lock|ci\.yml)(\W|$)`)
	blocks := []string{"github", "gitlab", "mise"}
	for _, c := range New("").Controls {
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
	type code struct {
		old      string
		severity string
	}
	want := map[string]code{
		"GH-REPOSITORY-PROTECTION-1":   {old: "ISSUE-501", severity: "critical"},
		"GH-REPOSITORY-PROTECTION-2":   {old: "ISSUE-505", severity: "high"},
		"GH-REPOSITORY-PROTECTION-3":   {old: "ISSUE-510", severity: "critical"},
		"GH-WORKFLOW-CONTAINER-1":      {old: "ISSUE-102", severity: "medium"},
		"GH-WORKFLOW-CONTAINER-2":      {old: "ISSUE-103", severity: "high"},
		"GH-WORKFLOW-ENV-1":            {old: "ISSUE-203", severity: "critical"},
		"GH-WORKFLOW-JOBS-1":           {old: "ISSUE-410", severity: "critical"},
		"GH-WORKFLOW-PERMISSIONS-1":    {old: "ISSUE-801", severity: "medium"},
		"GH-WORKFLOW-PERMISSIONS-2":    {old: "ISSUE-803", severity: "high"},
		"GH-WORKFLOW-RUN-1":            {old: "ISSUE-207", severity: "critical"},
		"GH-WORKFLOW-RUN-2":            {old: "ISSUE-209", severity: "high"},
		"GH-WORKFLOW-RUN-3":            {old: "ISSUE-411", severity: "high"},
		"GH-WORKFLOW-RUNNERS-1":        {old: "ISSUE-511", severity: "high"},
		"GH-WORKFLOW-RUNNERS-2":        {old: "ISSUE-512", severity: "high"},
		"GH-WORKFLOW-SECRETS-1":        {old: "ISSUE-302", severity: "high"},
		"GH-WORKFLOW-SECRETS-2":        {old: "ISSUE-307", severity: "low"},
		"GH-WORKFLOW-SECRETS-3":        {old: "ISSUE-309", severity: "critical"},
		"GH-WORKFLOW-SECRETS-4":        {old: "ISSUE-310", severity: "high"},
		"GH-WORKFLOW-SERVICES-1":       {old: "ISSUE-412", severity: "high"},
		"GH-WORKFLOW-SERVICES-2":       {old: "ISSUE-413", severity: "high"},
		"GH-WORKFLOW-SYNTAX-1":         {old: "ISSUE-423", severity: "low"},
		"GH-WORKFLOW-TRIGGERS-1":       {old: "ISSUE-705", severity: "high"},
		"GH-WORKFLOW-TRIGGERS-2":       {old: "ISSUE-802", severity: "critical"},
		"GH-WORKFLOW-TRIGGERS-3":       {old: "ISSUE-804", severity: "critical"},
		"GH-WORKFLOW-TRIGGERS-4":       {severity: "critical"},
		"GH-WORKFLOW-USES-1":           {old: "ISSUE-402", severity: "medium"},
		"GH-WORKFLOW-USES-2":           {old: "ISSUE-417", severity: "high"},
		"GH-WORKFLOW-USES-3":           {old: "ISSUE-701", severity: "high"},
		"GH-WORKFLOW-USES-4":           {old: "ISSUE-702", severity: "high"},
		"GH-WORKFLOW-USES-5":           {old: "ISSUE-703", severity: "critical"},
		"GH-WORKFLOW-USES-6":           {old: "ISSUE-707", severity: "critical"},
		"GH-WORKFLOW-USES-7":           {old: "ISSUE-713", severity: "high"},
		"GH-WORKFLOW-USES-8":           {old: "ISSUE-714", severity: "high"},
		"GH-WORKFLOW-USES-9":           {old: "ISSUE-715", severity: "critical"},
		"GH-WORKFLOW-USES-10":          {old: "ISSUE-716", severity: "low"},
		"GH-WORKFLOW-USES-11":          {old: "ISSUE-718", severity: "medium"},
		"GL-CI-CACHE-1":                {severity: "high"},
		"GL-CI-IMAGE-1":                {old: "ISSUE-101", severity: "high"},
		"GL-CI-IMAGE-2":                {old: "ISSUE-102", severity: "medium"},
		"GL-CI-IMAGE-3":                {old: "ISSUE-103", severity: "high"},
		"GL-CI-INCLUDE-1":              {old: "ISSUE-402", severity: "medium"},
		"GL-CI-INCLUDE-2":              {old: "ISSUE-403", severity: "low"},
		"GL-CI-INCLUDE-3":              {old: "ISSUE-404", severity: "medium"},
		"GL-CI-INCLUDE-4":              {old: "ISSUE-405", severity: "high"},
		"GL-CI-INCLUDE-5":              {old: "ISSUE-406", severity: "medium"},
		"GL-CI-INCLUDE-6":              {old: "ISSUE-408", severity: "high"},
		"GL-CI-INCLUDE-7":              {old: "ISSUE-409", severity: "medium"},
		"GL-CI-INCLUDE-8":              {old: "ISSUE-414", severity: "high"},
		"GL-CI-INCLUDE-9":              {severity: "high"},
		"GL-CI-INCLUDE-10":             {severity: "high"},
		"GL-CI-JOBS-1":                 {old: "ISSUE-401", severity: "medium"},
		"GL-CI-JOBS-2":                 {old: "ISSUE-410", severity: "critical"},
		"GL-CI-RUN-1":                  {old: "ISSUE-415", severity: "high"},
		"GL-CI-RUNNERS-1":              {old: "ISSUE-511", severity: "high"},
		"GL-CI-RUNNERS-2":              {old: "ISSUE-512", severity: "high"},
		"GL-CI-SCRIPT-1":               {old: "ISSUE-204", severity: "medium"},
		"GL-CI-SCRIPT-2":               {old: "ISSUE-411", severity: "high"},
		"GL-CI-SERVICES-1":             {old: "ISSUE-412", severity: "high"},
		"GL-CI-SERVICES-2":             {old: "ISSUE-413", severity: "high"},
		"GL-CI-VARIABLES-1":            {old: "ISSUE-203", severity: "critical"},
		"GL-CI-VARIABLES-2":            {old: "ISSUE-205", severity: "high"},
		"GL-PROJECT-CACHE-1":           {severity: "high"},
		"GL-PROJECT-MEMBERS-1":         {old: "ISSUE-507", severity: "medium"},
		"GL-PROJECT-MERGE-REQUEST-1":   {old: "ISSUE-502", severity: "high"},
		"GL-PROJECT-MERGE-REQUEST-2":   {old: "ISSUE-503", severity: "high"},
		"GL-PROJECT-MERGE-REQUEST-3":   {old: "ISSUE-504", severity: "high"},
		"GL-PROJECT-MERGE-REQUEST-4":   {old: "ISSUE-506", severity: "medium"},
		"GL-PROJECT-PROTECTION-1":      {old: "ISSUE-501", severity: "critical"},
		"GL-PROJECT-PROTECTION-2":      {old: "ISSUE-505", severity: "high"},
		"GL-PROJECT-PROTECTION-3":      {old: "ISSUE-510", severity: "critical"},
		"GL-PROJECT-SECURITY-POLICY-1": {old: "ISSUE-601", severity: "critical"},
		"GL-PROJECT-VARIABLES-1":       {old: "ISSUE-201", severity: "medium"},
		"GL-PROJECT-VARIABLES-2":       {old: "ISSUE-202", severity: "medium"},
		"MISE-CONFIG-1":                {old: "ISSUE-1010", severity: "medium"},
		"MISE-CONFIG-2":                {old: "ISSUE-1019", severity: "high"},
		"MISE-LOCKFILE-1":              {old: "ISSUE-1001", severity: "high"},
		"MISE-LOCKFILE-2":              {old: "ISSUE-1002", severity: "high"},
		"MISE-LOCKFILE-3":              {old: "ISSUE-1003", severity: "high"},
		"MISE-LOCKFILE-4":              {old: "ISSUE-1009", severity: "medium"},
		"MISE-LOCKFILE-5":              {old: "ISSUE-1004", severity: "high"},
		"MISE-LOCKFILE-6":              {old: "ISSUE-1018", severity: "high"},
		"MISE-LOCKFILE-7":              {old: "ISSUE-1005", severity: "medium"},
		"MISE-LOCKFILE-8":              {old: "ISSUE-1006", severity: "medium"},
		"MISE-LOCKFILE-9":              {old: "ISSUE-1007", severity: "low"},
		"MISE-LOCKFILE-10":             {old: "ISSUE-1008", severity: "low"},
		"MISE-SOURCES-1":               {old: "ISSUE-1013", severity: "high"},
		"MISE-SOURCES-2":               {old: "ISSUE-1014", severity: "high"},
		"MISE-SOURCES-3":               {old: "ISSUE-1015", severity: "high"},
		"MISE-SOURCES-4":               {old: "ISSUE-1016", severity: "medium"},
		"MISE-TASKS-1":                 {old: "ISSUE-1017", severity: "medium"},
		"MISE-VERSIONS-1":              {old: "ISSUE-1011", severity: "high"},
		"MISE-VERSIONS-2":              {old: "ISSUE-1012", severity: "high"},
	}
	got := map[string]code{}
	for path, issue := range catalogIssues() {
		assert.NotContains(t, got, issue.Code, "%s raises the code of another control", path)
		got[issue.Code] = code{old: issue.OldCode, severity: issue.Severity}
	}
	assert.Equal(t, want, got, "a code never changes, gets another meaning or loses its old code")
}

func sectionOf(page, title string) string {
	_, after, _ := strings.Cut(page, title+"\n")
	section, _, _ := strings.Cut(after, "\n## ")
	return section
}

func TestConventions(t *testing.T) {
	t.Parallel()
	page, err := os.ReadFile("../../../docs/understand-the-score.md")
	require.NoError(t, err)
	documented := regexp.MustCompile("`((?:GH|GL|MISE)-[A-Z-]+-\\d+)`").FindAllStringSubmatch(sectionOf(string(page), "## Team rules"), -1)
	var inPage []string
	for _, code := range documented {
		inPage = append(inPage, code[1])
	}
	var got []string
	for _, issue := range catalogIssues() {
		if issue.Convention {
			got = append(got, issue.Code)
		}
	}
	slices.Sort(got)
	assert.Equal(t, []string{
		"GH-WORKFLOW-RUNNERS-1",
		"GH-WORKFLOW-RUNNERS-2",
		"GH-WORKFLOW-SYNTAX-1",
		"GH-WORKFLOW-USES-10",
		"GH-WORKFLOW-USES-2",
		"GH-WORKFLOW-USES-7",
		"GL-CI-IMAGE-1",
		"GL-CI-INCLUDE-2",
		"GL-CI-INCLUDE-4",
		"GL-CI-INCLUDE-5",
		"GL-CI-INCLUDE-6",
		"GL-CI-INCLUDE-7",
		"GL-CI-INCLUDE-8",
		"GL-CI-JOBS-1",
		"GL-CI-RUN-1",
		"GL-CI-RUNNERS-1",
		"GL-CI-RUNNERS-2",
		"GL-PROJECT-MEMBERS-1",
		"GL-PROJECT-MERGE-REQUEST-4",
		"GL-PROJECT-SECURITY-POLICY-1",
		"MISE-CONFIG-1",
		"MISE-CONFIG-2",
		"MISE-LOCKFILE-10",
		"MISE-LOCKFILE-9",
		"MISE-SOURCES-1",
		"MISE-SOURCES-2",
		"MISE-SOURCES-3",
		"MISE-SOURCES-4",
		"MISE-TASKS-1",
		"MISE-VERSIONS-2",
	}, got)
	assert.ElementsMatch(t, got, inPage)
}

func TestCodesAreInOrder(t *testing.T) {
	t.Parallel()
	last := map[string]int{}
	for path, issue := range catalogIssues() {
		i := strings.LastIndex(issue.Code, "-")
		prefix := issue.Code[:i]
		number, err := strconv.Atoi(issue.Code[i+1:])
		require.NoError(t, err, issue.Code)
		assert.Equal(t, last[prefix]+1, number, "the codes of %s start at 1 and follow each other", path)
		last[prefix] = number
	}
}

func TestEveryTextIsSet(t *testing.T) {
	t.Parallel()
	for _, c := range New("").Controls {
		assert.NotEmpty(t, c.Description, c.Path())
	}
	for _, issue := range catalogIssues() {
		assert.NotEmpty(t, issue.Title, issue.Code)
		assert.NotEmpty(t, issue.Description, issue.Code)
		assert.NotEmpty(t, issue.Remediation, issue.Code)
		assert.Contains(t, []string{"", "premium", "ultimate"}, issue.RequiresTier, issue.Code)
		assert.Contains(t, []string{"low", "medium", "high", "critical"}, issue.Severity, issue.Code)
	}
}

func TestFixIsOneShortLine(t *testing.T) {
	t.Parallel()
	for _, issue := range catalogIssues() {
		assert.NotEmpty(t, issue.Fix, issue.Code)
		assert.LessOrEqual(t, len(issue.Fix), 90, issue.Code)
		assert.NotContains(t, issue.Fix, "\n", issue.Code)
		assert.False(t, strings.HasSuffix(issue.Fix, "."), issue.Code)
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
		"GL-CI-INCLUDE-1", "GH-WORKFLOW-USES-1",
		"GH-WORKFLOW-USES-3", "GH-WORKFLOW-USES-4", "GH-WORKFLOW-USES-5", "GH-WORKFLOW-USES-6", "GH-WORKFLOW-USES-7",
		"GH-WORKFLOW-USES-8", "GH-WORKFLOW-USES-9", "GH-WORKFLOW-USES-10",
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
		{name: "known", code: "GL-CI-IMAGE-2", want: want{severity: "medium", ok: true}},
		{name: "unknown", code: "GL-CI-IMAGE-999"},
		{name: "old code", code: "ISSUE-102"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := LookupIssue(tt.code)
			assert.Equal(t, tt.want, want{severity: got.Severity, ok: ok})
		})
	}
}

func TestLabels(t *testing.T) {
	t.Parallel()
	steps, err := os.ReadFile("../../policy/policies/lib/attack/attack.rego")
	require.NoError(t, err)
	page, err := os.ReadFile("../../../docs/understand-the-score.md")
	require.NoError(t, err)
	techniques := regexp.MustCompile(`"(T\d{4}[.\d]*)"`).FindAllStringSubmatch(string(steps), -1)
	assert.Len(t, techniques, 5)
	for _, technique := range techniques {
		assert.Contains(t, string(page), "| [`"+technique[1]+"`]", "a technique that users can look up")
	}
	for _, issue := range catalogIssues() {
		assert.True(t, issue.Convention || issue.OWASP != "", "%s needs an OWASP label", issue.Code)
		for _, id := range issue.Labels() {
			_, ok := catalog.LookupLabel(id)
			assert.True(t, ok, "%s has the unknown label %s", issue.Code, id)
		}
	}
}
