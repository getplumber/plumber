package capability

import (
	"reflect"
	"testing"

	"github.com/getplumber/plumber/internal/ir"
)

// The github_actions subject: each step's and nested step's `uses:` and the reusable
// workflow a caller runs, `@ref` stripped, lowercased, each once.
func TestGithubActionRefs(t *testing.T) {
	tests := map[string]struct {
		job  ir.Job
		want []string
	}{
		"steps and nested steps": {
			job: ir.Job{Uses: []ir.Action{
				{Uses: "actions/checkout@v4"},
				{Uses: "hashicorp/vault-action@v3"},
				{Uses: "Azure/get-keyvault-secrets@v1", Nested: true},
				{Uses: "actions/checkout@v5"},
			}},
			want: []string{"actions/checkout", "hashicorp/vault-action", "azure/get-keyvault-secrets"},
		},
		"local and docker refs kept as written": {
			job:  ir.Job{Uses: []ir.Action{{Uses: "./.github/actions/fetch"}, {Uses: "docker://alpine:3"}}},
			want: []string{"./.github/actions/fetch", "docker://alpine:3"},
		},
		"reusable workflow caller": {
			job:  ir.Job{ReusableWorkflowUses: "org/repo/.github/workflows/deploy.yml@main"},
			want: []string{"org/repo/.github/workflows/deploy.yml"},
		},
		"no uses": {},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if got := githubActionRefs(tc.job); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// The github_permissions subject: `<scope>:<level>` per scope, sorted; the shortcuts expand
// to every scope, id-token having no read level.
func TestGithubPermissions(t *testing.T) {
	var writeAll, readAll []string
	for _, s := range githubScopes {
		writeAll = append(writeAll, s+":write")
		if s != "id-token" {
			readAll = append(readAll, s+":read")
		}
	}
	tests := map[string]struct {
		perms any
		want  []string
	}{
		"map":              {map[string]string{"id-token": "write", "contents": "read"}, []string{"contents:read", "id-token:write"}},
		"map from json":    {map[string]any{"id-token": "write"}, []string{"id-token:write"}},
		"write-all":        {"write-all", writeAll},
		"read-all no oidc": {"read-all", readAll},
		"none":             {nil, nil},
		"unknown string":   {"${{ inputs.perms }}", nil},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if got := githubPermissions(tc.perms); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// The github_expressions subject: the context references of every text of the job (scripts,
// env values before merging, conditions, step inputs, registry passwords, reusable-workflow
// inputs and secrets), GITHUB_TOKEN left out, and `secrets: inherit` read as the whole
// secrets context.
func TestGithubExpressionRefs(t *testing.T) {
	tests := map[string]struct {
		job  ir.Job
		want []string
	}{
		"every text": {
			job: ir.Job{
				Scripts:   []string{"echo ${{ secrets.DEPLOY_KEY }} ${{ secrets.GITHUB_TOKEN }}"},
				Variables: map[string]string{"B": "${{ vars.VAULT_ADDR }}", "A": "${{ github.token }}"},
				Uses: []ir.Action{{Uses: "hashicorp/vault-action@v3", If: "${{ vars.ON }}", With: map[string]any{
					"url":    "${{ vars.VAULT_ADDR }}",
					"secret": "${{ secrets['NPM_TOKEN'] }}",
					"n":      3,
				}}},
				ReusableWith:    map[string]any{"env": "${{ inputs.environment }}"},
				ReusableSecrets: map[string]string{"token": "${{ secrets.github_token }}", "key": "${{ secrets.SIGNING_KEY }}"},
			},
			want: []string{"secrets.deploy_key", "github.token", "vars.vault_addr", "vars.on", "secrets.npm_token", "inputs.environment", "secrets.signing_key"},
		},
		"an env name reused by a later step": {
			job: ir.Job{
				Variables: map[string]string{"TOKEN": "${{ github.token }}"},
				EnvValues: []string{"${{ secrets.DEPLOY_KEY }}", "${{ github.token }}"},
			},
			want: []string{"github.token", "secrets.deploy_key"},
		},
		"a workflow-level env secret counts for every job": {
			job: ir.Job{
				Variables: map[string]string{"SENTRY_AUTH_TOKEN": "${{ secrets.SENTRY_AUTH_TOKEN }}"},
				EnvValues: []string{"${{ secrets.SENTRY_AUTH_TOKEN }}"},
				Scripts:   []string{"npm run lint"},
			},
			want: []string{"secrets.sentry_auth_token"},
		},
		"conditions and registry passwords": {
			job: ir.Job{
				If:        "${{ secrets.ENABLED != '' }}",
				ScriptIfs: []string{"", "${{ vars.RUN }}"},
				Image:     &ir.Image{Name: "private/app", CredentialsPassword: "${{ secrets.REG_PW }}"},
				Services:  []ir.Image{{Name: "db", CredentialsPassword: "${{ secrets.DB_REG_PW }}"}},
			},
			want: []string{"secrets.enabled", "vars.run", "secrets.reg_pw", "secrets.db_reg_pw"},
		},
		"secrets inherit": {
			job:  ir.Job{ReusableWorkflowUses: "org/repo/.github/workflows/deploy.yml@main", SecretsInherit: true},
			want: []string{"secrets"},
		},
		"nothing": {},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if got := githubExpressionRefs(tc.job); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// The references of one text: every `${{ }}` span, the bracket form read as a dotted path,
// whitespace dropped, a string literal never read as a reference.
func TestExpressionRefs(t *testing.T) {
	tests := map[string][]string{
		"no expression":                                        nil,
		"${{ secrets.A }}":                                     {"secrets.A"},
		"${{secrets.A}}-${{ secrets . B }}":                    {"secrets.A", "secrets.B"},
		"${{ secrets[ 'X' ] }}":                                {"secrets.X"},
		"${{ github.event.pull_request.title }}":               {"github.event.pull_request.title"},
		"${{ format('{0}', secrets.A) }}":                      {"secrets.A"},
		"${{ contains('secrets.FAKE', inputs.x) }}":            {"inputs.x"},
		"${{ hashFiles('**/go.sum') }}":                        nil,
		"${{ needs.build.outputs['image-tag'] }}":              {"needs.build.outputs.image-tag"},
		"${{ secrets.A || vars.B }} and ${{ steps.s.outputs.o": {"secrets.A", "vars.B"},
		"${{ toJSON(secrets) }}":                               {"secrets"},
		"${{ secrets[matrix.name] }}":                          {"secrets", "matrix.name"},
		"${{ toJSON(github) }} ${{ fromJSON(x).secrets }}":     {"github"},
		"${{ true && env }}":                                   {"env"},
		"${{ format('{{0}}', secrets.DEPLOY_KEY) }}":           {"secrets.DEPLOY_KEY"},
		"${{ toJSON(SECRETS) }}":                               {"SECRETS"},
	}
	for in, want := range tests {
		t.Run(in, func(t *testing.T) {
			if got := expressionRefs(in); !reflect.DeepEqual(got, want) {
				t.Errorf("expressionRefs(%q) = %q, want %q", in, got, want)
			}
		})
	}
}
