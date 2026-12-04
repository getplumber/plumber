package capability

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/getplumber/plumber/capability/capdecl"
)

// Spec 4.2: the schema decodes from YAML and from JSON with the same keys, the YAML (the
// file a user types) strictly, the served JSON tolerantly (spec 4.6).
func TestDeclaration_DecodeYAMLStrict_JSONTolerant(t *testing.T) {
	y := []byte("capabilities:\n  - name: secret_detection\n    recognizers:\n      - tool: gitleaks\n        images: [\"*gitleaks*\"]\n        commands: [\"*gitleaks*\"]\n      - gitlab_report_types: [secret_detection]\n        gitlab_include_template: [\"Jobs/Secret-Detection*\"]\n        gitlab_include_component: [\"*/secret-detection/*\"]\n")
	decls, err := DecodeYAML(y)
	if err != nil || len(decls) != 1 || decls[0].Name != "secret_detection" || len(decls[0].Recognizers) != 2 || decls[0].Recognizers[1].GitlabReportTypes[0] != "secret_detection" {
		t.Fatalf("yaml: %v %+v", err, decls)
	}
	j := []byte(`[{"name":"secret_detection","recognizers":[{"tool":"gitleaks","images":["*gitleaks*"]}]}]`)
	if d2, err := DecodeJSON(j); err != nil || d2[0].Recognizers[0].Tool != "gitleaks" {
		t.Fatalf("json: %v %+v", err, d2)
	}
	if _, err := DecodeYAML([]byte("capabilities:\n  - name: a\n    recognisers: []\n")); err == nil || !strings.Contains(err.Error(), "recognisers") {
		t.Fatalf("an unknown key must be refused by name, got %v", err)
	}
	// Spec 4.6 (ruling): the served JSON is decoded tolerantly, an unknown key ignored and
	// the known fields kept, so a newer platform's field never drops the list.
	tolerant, err := DecodeJSON([]byte(`[{"name":"a","future":1,"recognizers":[{"github_future_field":["x"],"commands":["y"]}]}]`))
	if err != nil || len(tolerant) != 1 || tolerant[0].Name != "a" || !reflect.DeepEqual(tolerant[0].Recognizers[0].Commands, []string{"y"}) {
		t.Fatalf("an unknown JSON key must be ignored and the known fields kept, got %v %+v", err, tolerant)
	}
	if _, err := DecodeJSON([]byte(`{"name":"a"}`)); err == nil {
		t.Fatal("a JSON value that is not an array must be refused")
	}
}

// A recognizer carrying only one of the provider fields of plumber#680 decodes from the
// served JSON and from YAML under its key, passes Validate, and survives
// PruneEmptyRecognizers: each field counts as a pattern (fieldsOf), so a provider-only org
// override is never refused or pruned.
func TestDeclaration_ProviderOnlyRecognizers(t *testing.T) {
	tests := map[string]struct {
		pattern string
		want    capdecl.Recognizer
	}{
		"gitlab_keywords":    {"secrets", capdecl.Recognizer{GitlabKeywords: []string{"secrets"}}},
		"github_actions":     {"my-org/custom-vault", capdecl.Recognizer{GithubActions: []string{"my-org/custom-vault"}}},
		"github_permissions": {"id-token:write", capdecl.Recognizer{GithubPermissions: []string{"id-token:write"}}},
		"github_expressions": {"secrets.*", capdecl.Recognizer{GithubExpressions: []string{"secrets.*"}}},
	}
	for key, tc := range tests {
		t.Run(key, func(t *testing.T) {
			pattern, want := tc.pattern, tc.want
			fromJSON, err := DecodeJSON([]byte(fmt.Sprintf(`[{"name":"custom","recognizers":[{%q:[%q]}]}]`, key, pattern)))
			if err != nil {
				t.Fatalf("json: %v", err)
			}
			fromYAML, err := DecodeYAML([]byte(fmt.Sprintf("capabilities:\n  - name: custom\n    recognizers:\n      - %s: [%q]\n", key, pattern)))
			if err != nil {
				t.Fatalf("yaml: %v", err)
			}
			for _, decls := range [][]Declaration{fromJSON, fromYAML} {
				if !reflect.DeepEqual(decls[0].Recognizers[0], want) {
					t.Fatalf("decoded %+v, want %+v", decls[0].Recognizers[0], want)
				}
				if err := Validate(decls); err != nil {
					t.Fatalf("Validate = %v, want nil", err)
				}
				pruned := PruneEmptyRecognizers(decls, func(string, int) { t.Fatal("the recognizer was pruned") })
				if len(pruned[0].Recognizers) != 1 {
					t.Fatalf("pruned to %+v", pruned)
				}
			}
		})
	}
}

// Spec 4.2 bounds and the name grammar, each refused with the violation named.
func TestValidate_Bounds(t *testing.T) {
	validDecl := Declaration{Name: "secret_detection", Recognizers: []capdecl.Recognizer{{Tool: "gitleaks", Images: []string{"*gitleaks*"}}}}

	manyCapabilities := make([]Declaration, 51)
	for i := range manyCapabilities {
		manyCapabilities[i] = Declaration{Name: fmt.Sprintf("cap%d", i), Recognizers: []capdecl.Recognizer{{Images: []string{"*x*"}}}}
	}

	manyRecognizers := make([]capdecl.Recognizer, 33)
	for i := range manyRecognizers {
		manyRecognizers[i] = capdecl.Recognizer{Images: []string{"*x*"}}
	}

	manyPatterns := make([]string, 65)
	for i := range manyPatterns {
		manyPatterns[i] = "*x*"
	}

	longPattern := strings.Repeat("a", 257)

	tests := []struct {
		name    string
		decls   []Declaration
		wantErr string
	}{
		{
			name:    "nil passes",
			decls:   nil,
			wantErr: "",
		},
		{
			name:    "a valid list passes",
			decls:   []Declaration{validDecl},
			wantErr: "",
		},
		{
			name:    "51 capabilities",
			decls:   manyCapabilities,
			wantErr: "at most 50 capabilities",
		},
		{
			name:    `name "Secret Detection"`,
			decls:   []Declaration{{Name: "Secret Detection", Recognizers: []capdecl.Recognizer{{Images: []string{"*x*"}}}}},
			wantErr: "a capability name must be 1 to 64 bytes of lowercase letters, digits, underscore or hyphen",
		},
		{
			name: "duplicate names",
			decls: []Declaration{
				{Name: "dup", Recognizers: []capdecl.Recognizer{{Images: []string{"*x*"}}}},
				{Name: "dup", Recognizers: []capdecl.Recognizer{{Images: []string{"*y*"}}}},
			},
			wantErr: "capability names must be unique",
		},
		{
			name:    "33 recognizers",
			decls:   []Declaration{{Name: "cap", Recognizers: manyRecognizers}},
			wantErr: "at most 32 recognizers per capability",
		},
		{
			name:    "a recognizer with no pattern",
			decls:   []Declaration{{Name: "cap", Recognizers: []capdecl.Recognizer{{Tool: "noop"}}}},
			wantErr: "a recognizer must carry at least one pattern",
		},
		{
			name:    "tool 65 bytes",
			decls:   []Declaration{{Name: "cap", Recognizers: []capdecl.Recognizer{{Tool: strings.Repeat("a", 65), Images: []string{"*x*"}}}}},
			wantErr: "tool must be 1 to 64 bytes without control characters",
		},
		{
			name:    "65 patterns",
			decls:   []Declaration{{Name: "cap", Recognizers: []capdecl.Recognizer{{Images: manyPatterns}}}},
			wantErr: "at most 64 patterns per field",
		},
		{
			name:    "a 257-byte pattern",
			decls:   []Declaration{{Name: "cap", Recognizers: []capdecl.Recognizer{{Images: []string{longPattern}}}}},
			wantErr: "a pattern must be 1 to 256 bytes without control characters",
		},
		{
			name:    "an empty pattern",
			decls:   []Declaration{{Name: "cap", Recognizers: []capdecl.Recognizer{{Images: []string{""}}}}},
			wantErr: "a pattern must be 1 to 256 bytes without control characters",
		},
		{
			name:    "a pattern with NEL",
			decls:   []Declaration{{Name: "cap", Recognizers: []capdecl.Recognizer{{Images: []string{"a\u0085b"}}}}},
			wantErr: "a pattern must be 1 to 256 bytes without control characters",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Validate(tt.decls)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Validate() = %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}

// Spec 4.2: the built-in list declares secret_detection with its six tools and nothing else;
// it is valid against its own bounds; each call is a fresh copy.
func TestBuiltin(t *testing.T) {
	b := Builtin()
	names := make([]string, len(b))
	for i, d := range b {
		names[i] = d.Name
	}
	if want := []string{"secret_detection", "secrets_access"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("Builtin() names = %v, want exactly %v", names, want)
	}
	wantTools := [][]string{
		{"gitleaks", "betterleaks", "trufflehog", "detect-secrets", "ggshield", "gitlab-secret-detection"},
		{"vault", "aws-secrets-manager", "aws-ssm-parameter-store", "gcp-secret-manager", "azure-key-vault", "1password", "bitwarden", "doppler", "infisical", "conjur", "kubernetes-secrets", "gitlab-secrets", "oidc", "github-secrets"},
	}
	for i, want := range wantTools {
		var tools []string
		for _, r := range b[i].Recognizers {
			tools = append(tools, r.Tool)
		}
		if !reflect.DeepEqual(tools, want) {
			t.Fatalf("Builtin() %s tools = %v, want %v in order", b[i].Name, tools, want)
		}
	}
	if err := Validate(Builtin()); err != nil {
		t.Fatalf("Validate(Builtin()) = %v, want nil", err)
	}
	a := Builtin()
	a[0].Recognizers[0].Tool = "mutated"
	fresh := Builtin()
	if fresh[0].Recognizers[0].Tool == "mutated" {
		t.Fatal("Builtin() shares its backing storage across calls")
	}
}

// Spec 4.2: the user list first, then the built-ins the user did not redeclare; a
// redeclared name replaces the built-in whole.
func TestEffective(t *testing.T) {
	if got := Effective(nil); !reflect.DeepEqual(got, Builtin()) {
		t.Fatalf("Effective(nil) = %+v, want Builtin()", got)
	}

	sast := Declaration{Name: "sast", Recognizers: []capdecl.Recognizer{{Tool: "semgrep", Commands: []string{"*semgrep*"}}}}
	got := Effective([]Declaration{sast})
	if len(got) != 3 || got[0].Name != "sast" || got[1].Name != "secret_detection" || got[2].Name != "secrets_access" {
		t.Fatalf("Effective([sast]) = %+v, want [sast, secret_detection, secrets_access]", got)
	}

	narrowed := Declaration{Name: "secret_detection", Recognizers: []capdecl.Recognizer{{Tool: "corp-scanner", Commands: []string{"*corp-scanner*"}}}}
	got = Effective([]Declaration{narrowed})
	if len(got) != 2 || got[0].Name != "secret_detection" || len(got[0].Recognizers) != 1 || got[0].Recognizers[0].Tool != "corp-scanner" {
		t.Fatalf("Effective([narrowed secret_detection]) = %+v, want exactly the user's own declaration", got)
	}
	for _, r := range got[0].Recognizers {
		if r.Tool == "gitleaks" {
			t.Fatal("Effective() merged the built-in's recognizers into the user's redeclared capability")
		}
	}
}

// Spec 4.3: plain globs, * crosses /, ? one rune, classes, case-sensitive, whole subject; a
// bad pattern is skipped with one warning naming it.
func TestCompile_Globs(t *testing.T) {
	decl := Declaration{Name: "secret_detection", Recognizers: []capdecl.Recognizer{{
		Tool:                   "gitleaks",
		Images:                 []string{"*gitleaks*"},
		GitlabIncludeTemplate:  []string{"Jobs/Secret-Detection*"},
		GitlabIncludeComponent: []string{"*/secret-detection/*"},
	}}}

	compiled := Compile([]Declaration{decl}, nil)
	if len(compiled) != 1 || len(compiled[0].Recognizers) != 1 {
		t.Fatalf("Compile() = %+v", compiled)
	}
	rec := compiled[0].Recognizers[0]

	matchField := func(fieldName, subject string) bool {
		for _, f := range rec.Fields {
			if f.Name != fieldName {
				continue
			}
			for _, p := range f.Patterns {
				if p.Glob.Match(subject) {
					return true
				}
			}
		}
		return false
	}

	if !matchField("images", "docker.io/zricethezav/gitleaks") {
		t.Fatal(`"*gitleaks*" must match "docker.io/zricethezav/gitleaks"`)
	}
	// "gitleaks" alone (no wildcard) must not match a subject that merely contains it: the
	// whole subject is matched, not a substring (spec 4.3).
	noWildcard := Compile([]Declaration{{Name: "x", Recognizers: []capdecl.Recognizer{{Images: []string{"gitleaks"}}}}}, nil)
	if noWildcard[0].Recognizers[0].Fields[0].Patterns[0].Glob.Match("docker.io/zricethezav/gitleaks") {
		t.Fatal(`"gitleaks" must not match "docker.io/zricethezav/gitleaks"`)
	}

	if !matchField("gitlab_include_template", "Jobs/Secret-Detection.gitlab-ci.yml") {
		t.Fatal(`"Jobs/Secret-Detection*" must match "Jobs/Secret-Detection.gitlab-ci.yml"`)
	}
	if !matchField("gitlab_include_component", "gitlab.com/components/secret-detection/secret-detection") {
		t.Fatal(`"*/secret-detection/*" must match "gitlab.com/components/secret-detection/secret-detection"`)
	}

	var warnings []string
	bad := Declaration{Name: "secret_detection", Recognizers: []capdecl.Recognizer{{Tool: "gitleaks", Images: []string{"[abc"}}}}
	Compile([]Declaration{bad}, func(msg string) { warnings = append(warnings, msg) })
	if len(warnings) != 1 {
		t.Fatalf("warn called %d times, want exactly once: %v", len(warnings), warnings)
	}
	if !strings.Contains(warnings[0], "secret_detection") || !strings.Contains(warnings[0], "images") || !strings.Contains(warnings[0], "[abc") {
		t.Fatalf("warn message %q must name the capability, the field and the pattern", warnings[0])
	}
}

// Spec 4.2, the gitlab_include_project field: the key decodes from the YAML (strictly) and
// from the served JSON, a recognizer carrying only this list is valid and survives the
// pruning of the served list, and its patterns count against the per-field bound, the
// error naming the field.
func TestDeclaration_Spec42_GitlabIncludeProject(t *testing.T) {
	y := []byte("capabilities:\n  - name: secret_detection\n    recognizers:\n      - tool: corp\n        gitlab_include_project: [\"security/ci-templates\"]\n")
	decls, err := DecodeYAML(y)
	if err != nil || len(decls) != 1 || !reflect.DeepEqual(decls[0].Recognizers[0].GitlabIncludeProject, []string{"security/ci-templates"}) {
		t.Fatalf("yaml: %v %+v", err, decls)
	}
	j := []byte(`[{"name":"secret_detection","recognizers":[{"gitlab_include_project":["*/ci-templates"]}]}]`)
	served, err := DecodeJSON(j)
	if err != nil || !reflect.DeepEqual(served[0].Recognizers[0].GitlabIncludeProject, []string{"*/ci-templates"}) {
		t.Fatalf("json: %v %+v", err, served)
	}
	if err := Validate(decls); err != nil {
		t.Fatalf("a recognizer with only gitlab_include_project must be valid, got %v", err)
	}
	pruned := PruneEmptyRecognizers(served, func(string, int) { t.Fatal("a recognizer with only gitlab_include_project was pruned") })
	if len(pruned[0].Recognizers) != 1 {
		t.Fatalf("pruned = %+v, want the recognizer kept", pruned)
	}

	many := make([]string, 65)
	for i := range many {
		many[i] = "*x*"
	}
	err = Validate([]Declaration{{Name: "cap", Recognizers: []capdecl.Recognizer{{GitlabIncludeProject: many}}}})
	if err == nil || !strings.Contains(err.Error(), `field "gitlab_include_project": at most 64 patterns per field`) {
		t.Fatalf("Validate() = %v, want the 64-pattern bound naming gitlab_include_project", err)
	}
}
