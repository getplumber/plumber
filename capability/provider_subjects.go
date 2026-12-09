package capability

import (
	"regexp"
	"sort"
	"strings"

	"github.com/getplumber/plumber/internal/ir"
)

// githubScopes are the GITHUB_TOKEN permission scopes `write-all` and `read-all` grant
// (docs.github.com, "Permissions for the GITHUB_TOKEN"). id-token has no read level, so
// `read-all` leaves it out.
var githubScopes = []string{
	"actions", "attestations", "checks", "contents", "deployments", "discussions", "id-token",
	"issues", "models", "packages", "pages", "pull-requests", "repository-projects",
	"security-events", "statuses",
}

// githubActionRefs is the github_actions subject of a job: each `uses:` reference of its
// steps (those a composite action pulls in included) and the reusable workflow a caller job
// runs, with the `@ref` stripped and lowercased (GitHub owner and repository names ignore
// case, so `Azure/x` and `azure/x` are one action), in order, each once.
func githubActionRefs(j ir.Job) []string {
	seen := map[string]bool{}
	var out []string
	add := func(ref string) {
		if i := strings.LastIndex(ref, "@"); i >= 0 {
			ref = ref[:i]
		}
		ref = strings.ToLower(ref)
		if ref != "" && !seen[ref] {
			seen[ref] = true
			out = append(out, ref)
		}
	}
	for _, a := range j.Uses {
		add(a.Uses)
	}
	add(j.ReusableWorkflowUses)
	return out
}

// githubPermissions is the github_permissions subject of a job: one `<scope>:<level>` per
// scope its own permissions block names, sorted. `write-all` and `read-all` expand to every
// scope (githubScopes) at that level. The caller passes the job's own block only: a
// workflow-level block reaches every job of the workflow, so like `secrets.GITHUB_TOKEN` it
// tells nothing about what one job does (a workflow granting `id-token: write` for its
// deploy job would otherwise mark its lint job too). A job with no block of its own has no
// subject.
func githubPermissions(p any) []string {
	var out []string
	switch v := p.(type) {
	case string:
		var level string
		switch v {
		case "write-all":
			level = "write"
		case "read-all":
			level = "read"
		default:
			return nil
		}
		for _, s := range githubScopes {
			if s == "id-token" && level == "read" {
				continue
			}
			out = append(out, s+":"+level)
		}
	case map[string]string:
		for scope, level := range v {
			out = append(out, scope+":"+level)
		}
	case map[string]any:
		for scope, level := range v {
			if l, ok := level.(string); ok {
				out = append(out, scope+":"+l)
			}
		}
	}
	sort.Strings(out)
	return out
}

// githubExpressionRefs is the github_expressions subject of a job: each context reference
// the `${{ }}` expressions of the job read, as a dotted path (`secrets.VAULT_TOKEN`; the
// bracket form `secrets['VAULT_TOKEN']` reads the same), or the bare context name when the
// whole context is read (`toJSON(secrets)`, `secrets[matrix.name]`), in order, each once.
// The texts read are its scripts, every env value of the workflow, the job, its container,
// its services and its steps (EnvValues, before a later block overwrites a name), its
// conditions, its step inputs, its container registry password, and the inputs and secrets
// it hands a reusable workflow. `secrets: inherit` hands every secret over, so it reads as the bare `secrets`.
// `secrets.GITHUB_TOKEN` is not a subject: it is the automatic token every job holds
// whatever its YAML says, so it never tells what a job does. Each reference is lowercased:
// GitHub reads context and property names ignoring case (`SECRETS.X` is `secrets.x`), and
// the patterns are lowercased to match.
//
// A workflow-level `env:` value is read for every job on purpose, unlike a workflow-level
// permissions block (githubPermissions): the runner puts that secret's value in each job's
// environment, so every job really holds it, while a permission is only a grant the job may
// never use.
func githubExpressionRefs(j ir.Job) []string {
	seen := map[string]bool{}
	var out []string
	scan := func(text string) {
		for _, ref := range expressionRefs(text) {
			ref = strings.ToLower(ref)
			if ref == "secrets.github_token" {
				continue
			}
			if !seen[ref] {
				seen[ref] = true
				out = append(out, ref)
			}
		}
	}
	for _, s := range j.Scripts {
		scan(s)
	}
	for _, k := range sortedKeys(j.Variables) {
		scan(j.Variables[k])
	}
	for _, v := range j.EnvValues {
		scan(v)
	}
	scan(j.If)
	for _, c := range j.ScriptIfs {
		scan(c)
	}
	if j.Image != nil {
		scan(j.Image.CredentialsPassword)
	}
	for _, svc := range j.Services {
		scan(svc.CredentialsPassword)
	}
	for _, a := range j.Uses {
		scan(a.If)
		for _, k := range sortedKeys(a.With) {
			if s, ok := a.With[k].(string); ok {
				scan(s)
			}
		}
	}
	for _, k := range sortedKeys(j.ReusableWith) {
		if s, ok := j.ReusableWith[k].(string); ok {
			scan(s)
		}
	}
	for _, k := range sortedKeys(j.ReusableSecrets) {
		scan(j.ReusableSecrets[k])
	}
	if j.SecretsInherit && !seen["secrets"] {
		out = append(out, "secrets")
	}
	return out
}

// githubContexts are the expression contexts a bare name can read whole
// (docs.github.com, "Contexts reference").
var githubContexts = map[string]bool{
	"github": true, "env": true, "vars": true, "job": true, "jobs": true, "steps": true,
	"runner": true, "secrets": true, "strategy": true, "matrix": true, "needs": true, "inputs": true,
}

// identifier is one name inside an expression body.
var identifier = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_-]*`)

// contextRef is one context reference inside an expression: a name followed by one or more
// `.member` or `['member']` accesses.
var contextRef = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_-]*(?:\s*(?:\.\s*[A-Za-z0-9_*-]+|\[\s*'[^']*'\s*\]))+`)

// bracketMember is one `['member']` access, rewritten `.member`.
var bracketMember = regexp.MustCompile(`\s*\[\s*'([^']*)'\s*\]`)

// expressionRefs returns the context references of every `${{ }}` expression in text, in
// order: a dotted reference with the bracket form rewritten as a dotted path and whitespace
// removed, and the bare name of a context read whole (bareContexts). A string literal is not
// read (`'secrets.X'` is text, not a reference), but the member of a bracket access is.
func expressionRefs(text string) []string {
	var out []string
	for {
		start := strings.Index(text, "${{")
		if start < 0 {
			return out
		}
		text = text[start+3:]
		// The expression ends at the first `}}` outside a string literal
		// (`format('{{0}}', secrets.X)`): blanking keeps every index in place.
		end := strings.Index(blankStringLiterals(text), "}}")
		if end < 0 {
			return out
		}
		body := []byte(blankStringLiterals(text[:end]))
		text = text[end+2:]
		type found struct {
			at  int
			ref string
		}
		var refs []found
		for _, loc := range contextRef.FindAllIndex(body, -1) {
			ref := bracketMember.ReplaceAllString(string(body[loc[0]:loc[1]]), ".$1")
			refs = append(refs, found{loc[0], strings.Join(strings.Fields(ref), "")})
			for k := loc[0]; k < loc[1]; k++ {
				body[k] = ' '
			}
		}
		for _, at := range bareContexts(body) {
			refs = append(refs, found{at[0], string(body[at[0]:at[1]])})
		}
		sort.SliceStable(refs, func(a, b int) bool { return refs[a].at < refs[b].at })
		for _, r := range refs {
			out = append(out, r.ref)
		}
	}
}

// bareContexts returns the spans of the context names an expression body reads whole, once
// its dotted references are blanked: a name of githubContexts that is not a member (no `.`
// before it) and not a function (no `(` after it), as in `toJSON(secrets)` or
// `secrets[matrix.name]`.
func bareContexts(body []byte) [][]int {
	var out [][]int
	for _, loc := range identifier.FindAllIndex(body, -1) {
		if !githubContexts[strings.ToLower(string(body[loc[0]:loc[1]]))] {
			continue
		}
		if prev := lastNonBlank(body[:loc[0]]); prev == '.' {
			continue
		}
		if next := firstNonBlank(body[loc[1]:]); next == '(' {
			continue
		}
		out = append(out, loc)
	}
	return out
}

// lastNonBlank is the last byte of b that is not a space or a tab, or 0.
func lastNonBlank(b []byte) byte {
	for k := len(b) - 1; k >= 0; k-- {
		if b[k] != ' ' && b[k] != '\t' {
			return b[k]
		}
	}
	return 0
}

// firstNonBlank is the first byte of b that is not a space or a tab, or 0.
func firstNonBlank(b []byte) byte {
	for _, c := range b {
		if c != ' ' && c != '\t' {
			return c
		}
	}
	return 0
}

// blankStringLiterals replaces each single-quoted string literal of an expression body with
// spaces, except the member of a bracket access (`['X']`), which contextRef reads.
func blankStringLiterals(body string) string {
	b := []byte(body)
	for i := 0; i < len(b); i++ {
		if b[i] != '\'' {
			continue
		}
		end := i + 1
		for end < len(b) && b[end] != '\'' {
			end++
		}
		if !precededByBracket(b, i) {
			for k := i; k <= end && k < len(b); k++ {
				b[k] = ' '
			}
		}
		i = end
	}
	return string(b)
}

// precededByBracket reports whether the quote at i opens the member of a bracket access:
// the previous non-blank byte is `[`.
func precededByBracket(b []byte, i int) bool {
	for k := i - 1; k >= 0; k-- {
		if b[k] == ' ' || b[k] == '\t' {
			continue
		}
		return b[k] == '['
	}
	return false
}

// sortedKeys returns m's keys sorted, so the subjects never depend on map order.
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
