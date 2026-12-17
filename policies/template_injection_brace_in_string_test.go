package policies_test

import (
	"context"
	"strings"
	"testing"

	opaengine "github.com/getplumber/plumber/internal/engine/opa"
)

func TestTemplateInjectionBraceInsideStringLiteral(t *testing.T) {
	const workflow = `name: format-injection
on: issue_comment
jobs:
  direct:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ format('{0}', github.event.comment.body) }}"
  escaped-quote:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ format('it''s {0}', github.event.issue.title) }}"
  env-redirect:
    runs-on: ubuntu-latest
    steps:
      - run: echo "BODY=${{ format('{0}', github.event.comment.body) }}" >> "$GITHUB_ENV"
  safe-quoted-expression:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ format('github.event.issue.title') }}"
  env-tojson-later-argument:
    runs-on: ubuntu-latest
    steps:
      - run: echo "X=${{ format('{0} {1}', github.event.comment.body, toJSON(github.sha)) }}" >> "$GITHUB_ENV"
  env-tojson-other-expression:
    runs-on: ubuntu-latest
    steps:
      - run: echo "A=${{ toJSON(github.sha) }} B=${{ github.event.issue.title }}" >> "$GITHUB_ENV"
  env-tojson-wrapped:
    runs-on: ubuntu-latest
    steps:
      - run: echo "B=${{ toJSON(github.event.comment.body) }}" >> "$GITHUB_ENV"
  heredoc-tojson-later-argument:
    runs-on: ubuntu-latest
    steps:
      - run: |
          cat <<'EOF'
          ${{ format('{0} {1}', github.event.comment.body, toJSON(github.sha)) }}
          EOF
  heredoc-tojson-other-expression:
    runs-on: ubuntu-latest
    steps:
      - run: |
          cat <<'EOF'
          ${{ toJSON(github.sha) }} ${{ github.event.issue.title }}
          EOF
  heredoc-tojson-wrapped:
    runs-on: ubuntu-latest
    steps:
      - run: |
          cat <<'EOF'
          ${{ toJSON(github.event.issue.title) }}
          EOF
  heredoc-tojson-nested:
    runs-on: ubuntu-latest
    steps:
      - run: |
          cat <<'EOF'
          ${{ toJSON(join(github.event.commits.*.message, ' ')) }}
          EOF
  env-tojson-nested:
    runs-on: ubuntu-latest
    steps:
      - run: echo "T=${{ toJSON(format('{0}', github.event.issue.title)) }}" >> "$GITHUB_ENV"
  env-fromjson-tojson:
    runs-on: ubuntu-latest
    steps:
      - run: echo "T=${{ fromJSON(toJSON(github.event.issue.title)) }}" >> "$GITHUB_ENV"
  heredoc-fromjson-tojson:
    runs-on: ubuntu-latest
    steps:
      - run: |
          cat <<'EOF'
          ${{ fromJSON(toJSON(github.event.issue.title)) }}
          EOF
  mixed-case-field:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.issue.Title }}"
  upper-case-context:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ GITHUB.EVENT.comment.BODY }}"
  bracket-field:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.comment['body'] }}"
  bracket-path:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github['event']['issue']['title'] }}"
  env-bracket-head-ref:
    runs-on: ubuntu-latest
    steps:
      - run: echo "REF=${{ github['head_ref'] }}" >> "$GITHUB_ENV"
  env-bound-format:
    runs-on: ubuntu-latest
    steps:
      - env:
          B: ${{ format('{0}', github.event.comment.body) }}
        run: echo "B=$B" >> "$GITHUB_ENV"
`
	// A pull request field reads empty on a push, whatever way the path is
	// spelled, so a push-only job that reads one is not flagged.
	const pushWorkflow = `name: push-only
on: push
jobs:
  push-bracket-pull-request-field:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request['head']['ref'] }}"
`
	engine := loadPolicies(t)
	var findings []opaengine.Finding
	for _, wf := range []string{workflow, pushWorkflow} {
		got, err := evaluateStrict(engine, context.Background(), scanWorkflow(t, wf), nil)
		if err != nil {
			t.Fatalf("evaluate policies: %v", err)
		}
		findings = append(findings, got...)
	}

	for _, tc := range []struct {
		job     string
		code    string
		want    int
		subject string
	}{
		{"direct", "ISSUE-207", 1, "format('{0}', github.event.comment.body)"},
		{"escaped-quote", "ISSUE-207", 1, "format('it''s {0}', github.event.issue.title)"},
		{"env-redirect", "ISSUE-209", 1, "format('{0}', github.event.comment.body)"},
		{"safe-quoted-expression", "ISSUE-207", 0, ""},
		// toJSON must wrap the untrusted field itself: a toJSON elsewhere in
		// the expression, or in another expression on the line, leaves the
		// field raw.
		{"env-tojson-later-argument", "ISSUE-209", 1, "format('{0} {1}', github.event.comment.body, toJSON(github.sha))"},
		{"env-tojson-other-expression", "ISSUE-209", 1, "github.event.issue.title"},
		{"env-tojson-wrapped", "ISSUE-209", 0, ""},
		{"heredoc-tojson-later-argument", "ISSUE-207", 1, "format('{0} {1}', github.event.comment.body, toJSON(github.sha))"},
		{"heredoc-tojson-other-expression", "ISSUE-207", 1, "github.event.issue.title"},
		{"heredoc-tojson-wrapped", "ISSUE-207", 0, ""},
		// toJSON with nested calls inside still escapes the whole value.
		{"heredoc-tojson-nested", "ISSUE-207", 0, ""},
		{"env-tojson-nested", "ISSUE-209", 0, ""},
		// fromJSON undoes the escaping toJSON did.
		{"env-fromjson-tojson", "ISSUE-209", 1, "fromJSON(toJSON(github.event.issue.title))"},
		{"heredoc-fromjson-tojson", "ISSUE-207", 1, "fromJSON(toJSON(github.event.issue.title))"},
		// Property names are case-insensitive and can be read with brackets.
		{"mixed-case-field", "ISSUE-207", 1, "github.event.issue.Title"},
		{"upper-case-context", "ISSUE-207", 1, "GITHUB.EVENT.comment.BODY"},
		{"bracket-field", "ISSUE-207", 1, "github.event.comment['body']"},
		{"bracket-path", "ISSUE-207", 1, "github['event']['issue']['title']"},
		{"env-bracket-head-ref", "ISSUE-209", 1, "github['head_ref']"},
		{"env-bound-format", "ISSUE-209", 1, "format('{0}', github.event.comment.body)"},
		{"push-bracket-pull-request-field", "ISSUE-207", 0, ""},
	} {
		matches := 0
		for _, f := range findings {
			if f.Code != tc.code || (f.Job != tc.job && !strings.HasSuffix(f.Job, "/"+tc.job)) {
				continue
			}
			matches++
			if tc.subject != "" && f.Subject != tc.subject {
				t.Errorf("%s %s: Subject = %q, want %q", tc.job, tc.code, f.Subject, tc.subject)
			}
		}
		if matches != tc.want {
			t.Errorf("%s: got %d %s findings, want %d", tc.job, matches, tc.code, tc.want)
		}
	}
}
