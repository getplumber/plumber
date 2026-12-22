package policies_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/getplumber/plumber/finding/identity"
	githubpkg "github.com/getplumber/plumber/github"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/internal/testsupport/pipelines"
	"github.com/getplumber/plumber/policies"
	"github.com/getplumber/plumber/utils"
)

// parseGitLabCI and parseGitHubActions are the shared test-time parsers
// (internal/testsupport/pipelines), under the names these tests were
// written with. The fixtures here never need a workflow file path on their
// jobs, so the GitHub one is called without one.
var parseGitLabCI = pipelines.ParseGitLabCI

func parseGitHubActions(t *testing.T, data []byte) *ir.NormalizedPipeline {
	t.Helper()
	return pipelines.ParseGitHubWorkflow(t, data, "")
}

// TestIssue102_ImageMutableTag drives the embedded image_mutable_tag policy
// against real CI/CD fixtures for both GitLab and GitHub. The same Rego
// policy is used unchanged — only the test-time YAML → IR parser differs
// per provider, which is the whole point of the multi-provider refactor.
func TestIssue102_ImageMutableTag(t *testing.T) {
	type fixture struct {
		file            string
		expectedJobHits []string
	}
	type providerSuite struct {
		name     string
		dir      string
		parse    func(*testing.T, []byte) *ir.NormalizedPipeline
		fixtures []fixture
	}

	suites := []providerSuite{
		{
			name:  "gitlab",
			dir:   filepath.Join("testdata", "ISSUE-102", "gitlab"),
			parse: parseGitLabCI,
			fixtures: []fixture{
				{"violation_latest.gitlab-ci.yml", []string{"deploy"}},
				{"violation_wildcards.gitlab-ci.yml", []string{"ci"}},
				{"clean.gitlab-ci.yml", nil},
				{"clean_exempt_image.gitlab-ci.yml", []string{"deploy"}},
			},
		},
		{
			name:  "github",
			dir:   filepath.Join("testdata", "ISSUE-102", "github"),
			parse: parseGitHubActions,
			fixtures: []fixture{
				{"violation_latest.workflow.yml", []string{"deploy"}},
				{"violation_wildcards.workflow.yml", []string{"ci"}},
				{"clean.workflow.yml", nil},
				{"clean_exempt_image.workflow.yml", []string{"deploy"}},
				{"violation_docker_step.workflow.yml", []string{"container-no-tag", "latest-tag", "no-tag"}},
				{"clean_docker_step.workflow.yml", nil},
			},
		},
	}

	forbiddenTags := []string{"latest", "dev", "*-alpha"}
	cfg := map[string]any{
		"imageMutableTag": map[string]any{"forbiddenTags": forbiddenTags},
		"containerImageMustNotUseForbiddenTags": map[string]any{
			"exemptImages": []string{"ghcr.io/my-org/report-tool", "debian"},
		},
	}

	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	for _, suite := range suites {
		for _, fx := range suite.fixtures {
			t.Run(suite.name+"/"+fx.file, func(t *testing.T) {
				path := filepath.Join(suite.dir, fx.file)
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("read fixture: %v", err)
				}
				pipeline := suite.parse(t, data)

				findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
				if err != nil {
					t.Fatalf("evaluate: %v", err)
				}

				hits := make([]string, 0, len(findings))
				for _, f := range findings {
					if f.Code != "ISSUE-102" {
						continue
					}
					hits = append(hits, f.Job)
				}
				sort.Strings(hits)
				sort.Strings(fx.expectedJobHits)
				if !stringSlicesEqual(hits, fx.expectedJobHits) {
					t.Fatalf("%s/%s: expected hits on %v, got %v",
						suite.name, fx.file, fx.expectedJobHits, hits)
				}
			})
		}
	}
}

// TestIssue509_ExcessivePermissions drives the excessive_permissions
// policy against real GitHub workflow fixtures. It uses the real
// production collector (ScanGitHubWorkflowsWithProgress) rather than the test-time
// parser to exercise the permissions propagation end-to-end.
func TestIssue509_ExcessivePermissions(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{
			fixture:      "violation_workflow_write_all.yml",
			expectedHits: []string{"violation_workflow_write_all/publish"},
		},
		{
			fixture:      "violation_job_write_all.yml",
			expectedHits: []string{"violation_job_write_all/loose"},
		},
		{
			fixture:      "clean_minimal.yml",
			expectedHits: nil,
		},
	}

	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			// Stage the fixture under a fake .github/workflows/ dir so
			// ScanGitHubWorkflowsWithProgress can discover it unmodified.
			tmp := t.TempDir()
			wfDir := filepath.Join(tmp, ".github", "workflows")
			if err := os.MkdirAll(wfDir, 0o755); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join("testdata", "ISSUE-803", "github", tc.fixture)
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if err := os.WriteFile(filepath.Join(wfDir, tc.fixture), data, 0o644); err != nil {
				t.Fatal(err)
			}

			pipeline, _, err := githubpkg.ScanGitHubWorkflowsWithProgress("owner/repo", "main", tmp, "", false, true, nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}

			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}

			hits := make([]string, 0, len(findings))
			for _, f := range findings {
				if f.Code != "ISSUE-803" {
					continue
				}
				hits = append(hits, f.Job)
			}
			sort.Strings(hits)
			expected := append([]string(nil), tc.expectedHits...)
			sort.Strings(expected)
			if !stringSlicesEqual(hits, expected) {
				t.Fatalf("%s: expected %v, got %v", tc.fixture, expected, hits)
			}
		})
	}
}

// TestIssue414_DangerousTriggers drives the dangerous_triggers policy.
// ISSUE-802 fires only on the exploitable combination — a dangerous
// trigger AND a checkout of fork-controlled code — so the violation
// fixtures pin the checkout ref to the PR / workflow_run head, and the
// clean fixtures cover a metadata-only job and a fork-guarded job. The
// test exercises the real production collector (ScanGitHubWorkflowsWithProgress).
func TestIssue414_DangerousTriggers(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
		// line and ref are the finding's: its checkout step's line and the
		// fork-controlled ref. Checked when set.
		line int
		ref  string
	}{
		// pull_request_target exploits are owned by ISSUE-804
		// (pull-request-target-with-head-checkout). ISSUE-802 must
		// stay silent on this fixture to avoid double-firing on the
		// same job; ISSUE-804's own test asserts the fire.
		{
			fixture:      "violation_pull_request_target.yml",
			expectedHits: nil,
		},
		{
			fixture:      "violation_workflow_run.yml",
			expectedHits: []string{"violation_workflow_run/post"},
		},
		{
			fixture:      "clean_pull_request.yml",
			expectedHits: nil,
		},
		// pull_request_target without an untrusted checkout — the
		// common, safe metadata pattern. Must stay silent.
		{
			fixture:      "clean_metadata_no_checkout.yml",
			expectedHits: nil,
		},
		// pull_request_target + head checkout, but a job-level `if:`
		// restricts execution to same-repo PRs. Must stay silent.
		{
			fixture:      "clean_fork_guard.yml",
			expectedHits: nil,
		},
		// The extended dangerous-events set: the job is reachable from
		// seven dangerous events AND checks out fork-controlled code. The
		// risk is a per-JOB property, so it fires exactly once regardless
		// of how many dangerous triggers reach it (#235 de-dup).
		{
			fixture:      "violation_extended_triggers.yml",
			expectedHits: []string{"violation_extended_triggers/comment-handler"},
		},
		// #235: workflow_run job gated to upstream PUSH events. The
		// run head is a trusted base-repo commit, not fork code, so
		// the job is safe and must stay silent.
		{
			fixture:      "clean_workflow_run_push_guard.yml",
			expectedHits: nil,
		},
		// #235: comment-trigger job gated by a trusted author_association
		// allowlist (OWNER/MEMBER/COLLABORATOR). Untrusted users cannot
		// reach the checkout, so the job is safe and must stay silent.
		{
			fixture:      "clean_author_association_allowlist.yml",
			expectedHits: nil,
		},
		// #235: the `== 'OWNER' || == 'MEMBER'` allowlist form. Safe.
		{
			fixture:      "clean_author_association_equality.yml",
			expectedHits: nil,
		},
		// #235 guard: an `author_association != 'OWNER'` denylist is NOT
		// a trusted-author allowlist — untrusted commenters still pass —
		// so the job stays exploitable and must keep firing.
		{
			fixture:      "violation_author_association_negation.yml",
			expectedHits: []string{"violation_author_association_negation/handler"},
		},
		// #747: the fork commit reaches the checkout through step and job
		// outputs.
		{
			fixture:      "violation_job_output.yml",
			expectedHits: []string{"violation_job_output/test"},
			line:         26,
			ref:          "github.event.workflow_run.head_sha",
		},
		{
			fixture:      "violation_job_output_second_checkout.yml",
			expectedHits: []string{"violation_job_output_second_checkout/test"},
			line:         18,
			ref:          "github.event.workflow_run.head_sha",
		},
		{
			fixture:      "violation_job_output_env.yml",
			expectedHits: []string{"violation_job_output_env/test"},
		},
		{
			fixture:      "violation_job_output_or_chain.yml",
			expectedHits: []string{"violation_job_output_or_chain/test"},
		},
		{
			fixture:      "violation_job_output_chained.yml",
			expectedHits: []string{"violation_job_output_chained/test"},
		},
		{
			fixture:      "violation_step_output.yml",
			expectedHits: []string{"violation_step_output/test"},
		},
		// #747: an output that never holds the fork commit, and a job
		// guarded to upstream pushes.
		{
			fixture:      "clean_job_output_base_sha.yml",
			expectedHits: nil,
		},
		{
			fixture:      "clean_job_output_compared.yml",
			expectedHits: nil,
		},
		{
			fixture:      "clean_job_output_same_env_name.yml",
			expectedHits: nil,
		},
		{
			fixture:      "clean_job_output_push_guard.yml",
			expectedHits: nil,
		},
		{
			fixture:      "clean_job_output_source_push_guard.yml",
			expectedHits: nil,
		},
	}

	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			tmp := t.TempDir()
			wfDir := filepath.Join(tmp, ".github", "workflows")
			if err := os.MkdirAll(wfDir, 0o755); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join("testdata", "ISSUE-802", "github", tc.fixture)
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if err := os.WriteFile(filepath.Join(wfDir, tc.fixture), data, 0o644); err != nil {
				t.Fatal(err)
			}

			pipeline, _, err := githubpkg.ScanGitHubWorkflowsWithProgress("owner/repo", "main", tmp, "", false, true, nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}

			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}

			hits := make([]string, 0, len(findings))
			for _, f := range findings {
				if f.Code != "ISSUE-802" {
					continue
				}
				hits = append(hits, f.Job)
				if tc.line != 0 && (f.Line != tc.line || f.Subject != tc.ref) {
					t.Errorf("%s: finding on line %d for %q, want line %d for %q", tc.fixture, f.Line, f.Subject, tc.line, tc.ref)
				}
			}
			sort.Strings(hits)
			expected := append([]string(nil), tc.expectedHits...)
			sort.Strings(expected)
			if !stringSlicesEqual(hits, expected) {
				t.Fatalf("%s: expected %v, got %v", tc.fixture, expected, hits)
			}
		})
	}
}

// TestIssue206_TemplateInjection drives the template_injection policy
// against fixtures covering the two most common unsafe patterns and
// the canonical safe env-variable workaround.
func TestIssue206_TemplateInjection(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{
			fixture:      "violation_pr_title.yml",
			expectedHits: []string{"violation_pr_title/bad"},
		},
		{
			fixture:      "violation_head_ref.yml",
			expectedHits: []string{"violation_head_ref/bad"},
		},
		{
			fixture:      "violation_comment_body.yml",
			expectedHits: []string{"violation_comment_body/bad"},
		},
		{
			fixture:      "clean_env_var.yml",
			expectedHits: nil,
		},
		{
			fixture:      "clean_pr_number.yml",
			expectedHits: nil,
		},
		{
			fixture:      "clean_event_fork.yml",
			expectedHits: nil,
		},
		{
			// Base-repo default_branch is admin metadata, not
			// attacker-controlled (#230). Must not fire.
			fixture:      "clean_base_default_branch.yml",
			expectedHits: nil,
		},
		{
			// Fork's default_branch is attacker-renamable; must
			// still fire (#230).
			fixture:      "violation_fork_default_branch.yml",
			expectedHits: []string{"violation_fork_default_branch/bad"},
		},
		{
			// workflow_run head_repository is the fork on a fork-PR
			// run; its default_branch is attacker-controlled (#230).
			fixture:      "violation_workflow_run_default_branch.yml",
			expectedHits: []string{"violation_workflow_run_default_branch/bad"},
		},
		{
			// Safe sink (#229): toJSON + quoted heredoc. Must not fire.
			fixture:      "clean_tojson_quoted_heredoc.yml",
			expectedHits: nil,
		},
		{
			// toJSON alone (no heredoc): $() still fires. Must fire (#229).
			fixture:      "violation_tojson_no_heredoc.yml",
			expectedHits: []string{"violation_tojson_no_heredoc/bad"},
		},
		{
			// Quoted heredoc alone (raw expr): EOF breakout. Must fire (#229).
			fixture:      "violation_raw_in_quoted_heredoc.yml",
			expectedHits: []string{"violation_raw_in_quoted_heredoc/bad"},
		},
		{
			// Unquoted heredoc still expands $(). Must fire (#229).
			fixture:      "violation_tojson_unquoted_heredoc.yml",
			expectedHits: []string{"violation_tojson_unquoted_heredoc/bad"},
		},
		{
			// A pull request field in a workflow no pull request runs is
			// empty, and a comparison is a boolean: a constant, no finding.
			fixture:      "clean_constant_on_push.yml",
			expectedHits: nil,
		},
		{
			// The same expression once a pull request runs the workflow.
			fixture:      "violation_head_ref_on_pull_request_and_push.yml",
			expectedHits: []string{"violation_head_ref_on_pull_request_and_push/generate"},
		},
		{
			// A comparison or contains() over a free-text field expands
			// to true or false, which carries no payload (#624).
			fixture:      "clean_boolean_expression.yml",
			expectedHits: nil,
		},
		{
			// The boolean forms GitHub was seen to expand to true or
			// false over every payload (#624).
			fixture:      "clean_boolean_forms.yml",
			expectedHits: nil,
		},
		{
			// && and || expand to an operand: the field itself reaches
			// the script (#624). Must fire on every job.
			fixture: "violation_boolean_operand.yml",
			expectedHits: []string{
				"violation_boolean_operand/and_operand",
				"violation_boolean_operand/call_argument",
				"violation_boolean_operand/comparison_or_operand",
				"violation_boolean_operand/contains_and_operand",
				"violation_boolean_operand/deep_index",
				"violation_boolean_operand/deep_nesting",
				"violation_boolean_operand/group_operand",
				"violation_boolean_operand/index_field",
				"violation_boolean_operand/index_expression",
				"violation_boolean_operand/index_last_field",
				"violation_boolean_operand/index_number",
				"violation_boolean_operand/paren_field",
				"violation_boolean_operand/operand_or_false",
				"violation_boolean_operand/or_operand",
			},
		},
		{
			// An index holding a literal reads the field it names.
			fixture:      "violation_index_field.yml",
			expectedHits: []string{"violation_index_field/bad"},
		},
		{
			// The left operand of && only comes out when it is empty (#624).
			fixture:      "clean_and_left_operand.yml",
			expectedHits: nil,
		},
		{
			// The last operand of an && chain still reaches the script.
			fixture: "violation_and_operand.yml",
			expectedHits: []string{
				"violation_and_operand/and_after_or",
				"violation_and_operand/argument_before_and",
				"violation_and_operand/both_sides",
				"violation_and_operand/group_in_or",
				"violation_and_operand/index_with_and",
				"violation_and_operand/last_of_chain",
				"violation_and_operand/or_after_and",
				"violation_and_operand/or_before_and",
				"violation_and_operand/right_of_and",
				"violation_and_operand/right_of_group",
			},
		},
	}

	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			tmp := t.TempDir()
			wfDir := filepath.Join(tmp, ".github", "workflows")
			if err := os.MkdirAll(wfDir, 0o755); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join("testdata", "ISSUE-207", "github", tc.fixture)
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if err := os.WriteFile(filepath.Join(wfDir, tc.fixture), data, 0o644); err != nil {
				t.Fatal(err)
			}

			pipeline, _, err := githubpkg.ScanGitHubWorkflowsWithProgress("owner/repo", "main", tmp, "", false, true, nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}

			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}

			hits := make([]string, 0, len(findings))
			for _, f := range findings {
				if f.Code != "ISSUE-207" {
					continue
				}
				hits = append(hits, f.Job)
			}
			sort.Strings(hits)
			expected := append([]string(nil), tc.expectedHits...)
			sort.Strings(expected)
			if !stringSlicesEqual(hits, expected) {
				t.Fatalf("%s: expected %v, got %v", tc.fixture, expected, hits)
			}
		})
	}
}

// TestIssue208_InsecureCommands drives the insecure_commands policy
// against a violation where `ACTIONS_ALLOW_UNSECURE_COMMANDS: 'true'`
// is set at the job level, and a baseline job with benign env vars.
func TestIssue208_InsecureCommands(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{
			fixture:      "violation_enabled.yml",
			expectedHits: []string{"violation_enabled/bad"},
		},
		{
			fixture:      "clean.yml",
			expectedHits: nil,
		},
	}

	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			tmp := t.TempDir()
			wfDir := filepath.Join(tmp, ".github", "workflows")
			if err := os.MkdirAll(wfDir, 0o755); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join("testdata", "ISSUE-208", "github", tc.fixture)
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if err := os.WriteFile(filepath.Join(wfDir, tc.fixture), data, 0o644); err != nil {
				t.Fatal(err)
			}

			pipeline, _, err := githubpkg.ScanGitHubWorkflowsWithProgress("owner/repo", "main", tmp, "", false, true, nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}

			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}

			hits := make([]string, 0, len(findings))
			for _, f := range findings {
				if f.Code != "ISSUE-208" {
					continue
				}
				hits = append(hits, f.Job)
			}
			sort.Strings(hits)
			expected := append([]string(nil), tc.expectedHits...)
			sort.Strings(expected)
			if !stringSlicesEqual(hits, expected) {
				t.Fatalf("%s: expected %v, got %v", tc.fixture, expected, hits)
			}
		})
	}
}

// TestIssue307_Artipacked drives the artipacked policy under the graded
// model. A persisted-credential checkout (A) always fires, but the
// severity depends on whether `.git` is packed into an artifact (B):
//   - A ∧ B  → ISSUE-310 (high): the demonstrable ArtiPACKED leak.
//   - A ∧ ¬B → ISSUE-307 (low): latent hygiene.
//   - ¬A     → nothing (credentials disabled, or a v1 checkout, #699).
//
// expectedCodes lists the ISSUE codes each fixture must produce.
func TestIssue307_Artipacked(t *testing.T) {
	cases := []struct {
		fixture       string
		expectedCodes []string
	}{
		{
			fixture:       "violation_default_checkout.yml",
			expectedCodes: []string{"ISSUE-310"},
		},
		{
			fixture:       "violation_persist_true.yml",
			expectedCodes: []string{"ISSUE-310"},
		},
		{
			fixture:       "low_persisted_no_upload.yml",
			expectedCodes: []string{"ISSUE-307"},
		},
		{
			fixture:       "low_upload_scoped_path.yml",
			expectedCodes: []string{"ISSUE-307"},
		},
		{
			fixture:       "clean_credentials_disabled.yml",
			expectedCodes: nil,
		},
		{
			fixture:       "clean_credentials_disabled_quoted.yml",
			expectedCodes: nil,
		},
		{
			fixture:       "clean_checkout_v1.yml",
			expectedCodes: nil,
		},
		{
			fixture:       "clean_checkout_v1_no_upload.yml",
			expectedCodes: nil,
		},
		{
			fixture:       "low_checkout_v1_sha.yml",
			expectedCodes: []string{"ISSUE-307"},
		},
	}

	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			tmp := t.TempDir()
			wfDir := filepath.Join(tmp, ".github", "workflows")
			if err := os.MkdirAll(wfDir, 0o755); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join("testdata", "ISSUE-307", "github", tc.fixture)
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if err := os.WriteFile(filepath.Join(wfDir, tc.fixture), data, 0o644); err != nil {
				t.Fatal(err)
			}

			pipeline, _, err := githubpkg.ScanGitHubWorkflowsWithProgress("owner/repo", "main", tmp, "", false, true, nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}

			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}

			codes := make([]string, 0, len(findings))
			for _, f := range findings {
				if f.Code == "ISSUE-307" || f.Code == "ISSUE-310" {
					codes = append(codes, f.Code)
				}
			}
			sort.Strings(codes)
			expected := append([]string(nil), tc.expectedCodes...)
			sort.Strings(expected)
			if !stringSlicesEqual(codes, expected) {
				t.Fatalf("%s: expected %v, got %v", tc.fixture, expected, codes)
			}
		})
	}
}

// TestIssue103_ImagePinnedByDigest drives the image_pinned_by_digest
// policy against GitLab and GitHub fixtures, covering both the tagged
// violation and the digest-pinned clean baseline. The policy only
// fires when mustBePinnedByDigest is explicitly enforced in the
// input config.
func TestIssue103_ImagePinnedByDigest(t *testing.T) {
	type fixture struct {
		file            string
		expectedJobHits []string
	}
	type providerSuite struct {
		name     string
		dir      string
		parse    func(*testing.T, []byte) *ir.NormalizedPipeline
		fixtures []fixture
	}

	suites := []providerSuite{
		{
			name:  "gitlab",
			dir:   filepath.Join("testdata", "ISSUE-103", "gitlab"),
			parse: parseGitLabCI,
			fixtures: []fixture{
				{"violation_tagged.gitlab-ci.yml", []string{"build", "deploy"}},
				{"clean_pinned.gitlab-ci.yml", nil},
				{"clean_exempt_image.gitlab-ci.yml", []string{"deploy", "report-release"}},
			},
		},
		{
			name:  "github",
			dir:   filepath.Join("testdata", "ISSUE-103", "github"),
			parse: parseGitHubActions,
			fixtures: []fixture{
				{"violation_tagged.workflow.yml", []string{"build"}},
				{"clean_pinned.workflow.yml", nil},
				{"clean_exempt_image.workflow.yml", []string{"deploy", "report-release"}},
				{"violation_docker_step.workflow.yml", []string{"docker-ghcr", "docker-no-tag", "docker-tag"}},
				{"clean_docker_step_digest.workflow.yml", nil},
			},
		},
	}

	cfg := map[string]any{
		// An exemption covers an exempt image on a forbidden tag only.
		"imageMutableTag": map[string]any{"forbiddenTags": []string{"latest"}},
		"containerImageMustNotUseForbiddenTags": map[string]any{
			"mustBePinnedByDigest": true,
			"exemptImages":         []string{"ghcr.io/my-org/report-tool", "debian"},
		},
	}

	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	for _, suite := range suites {
		for _, fx := range suite.fixtures {
			t.Run(suite.name+"/"+fx.file, func(t *testing.T) {
				path := filepath.Join(suite.dir, fx.file)
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("read fixture: %v", err)
				}
				pipeline := suite.parse(t, data)

				findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
				if err != nil {
					t.Fatalf("evaluate: %v", err)
				}

				hits := make([]string, 0, len(findings))
				for _, f := range findings {
					if f.Code != "ISSUE-103" {
						continue
					}
					hits = append(hits, f.Job)
				}
				sort.Strings(hits)
				expected := append([]string(nil), fx.expectedJobHits...)
				sort.Strings(expected)
				if !stringSlicesEqual(hits, expected) {
					t.Fatalf("%s/%s: expected %v, got %v",
						suite.name, fx.file, expected, hits)
				}
			})
		}
	}
}

// TestIssue412_DockerInDocker flags GitLab jobs attaching a DinD service.
func TestIssue412_DockerInDocker(t *testing.T) {
	runGitLabPolicyCases(t, "ISSUE-412", []policyCase{
		{"violation_dind.gitlab-ci.yml", []string{"docker-build"}},
		{"clean_kaniko.gitlab-ci.yml", nil},
	}, nil)
}

// TestIssue413_DockerInDockerInsecure flags DinD with an insecure daemon: TLS
// switched off, the daemon on the plain-TCP port, or both.
//
// Each of the three violation fixtures renders a different branch of
// _insecure_detail, and the rendered sentence is asserted rather than only the
// job it lands on. The combined branch is the one that historically joined its
// two clauses with a semicolon, which the message lint's rule 3 now forbids:
// until these fixtures existed, no message from that branch reached the lint,
// so a semicolon could have come back unnoticed (PR #484 review). Asserting
// the sentences here also means all four branches, the fallback included by
// exhaustion, are accounted for.
func TestIssue413_DockerInDockerInsecure(t *testing.T) {
	runGitLabPolicyCases(t, "ISSUE-413", []policyCase{
		{"violation_tls_disabled.gitlab-ci.yml", []string{"docker-build"}},
		{"violation_tls_disabled_and_host.gitlab-ci.yml", []string{"docker-build"}},
		{"violation_host_only.gitlab-ci.yml", []string{"docker-build"}},
		{"clean_tls_enabled.gitlab-ci.yml", nil},
	}, nil)

	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	for _, tc := range []struct{ fixture, wantMessage string }{
		{
			"violation_tls_disabled.gitlab-ci.yml",
			"Job `docker-build` runs Docker-in-Docker with an insecure daemon: the `DOCKER_TLS_CERTDIR` variable is empty, so TLS is off.",
		},
		{
			"violation_tls_disabled_and_host.gitlab-ci.yml",
			"Job `docker-build` runs Docker-in-Docker with an insecure daemon: the `DOCKER_TLS_CERTDIR` variable is empty and `DOCKER_HOST` uses the non-TLS port 2375 (`tcp://docker:2375`).",
		},
		{
			"violation_host_only.gitlab-ci.yml",
			"Job `docker-build` runs Docker-in-Docker with an insecure daemon: the `DOCKER_HOST` variable uses the non-TLS port 2375 (`tcp://docker:2375`).",
		},
	} {
		t.Run(tc.fixture+"/message", func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", "ISSUE-413", "gitlab", tc.fixture))
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			findings, err := evaluateStrict(engine, context.Background(), parseGitLabCI(t, data), nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			var got []string
			for _, f := range findings {
				if f.Code == "ISSUE-413" {
					got = append(got, f.Message)
				}
			}
			if len(got) != 1 {
				t.Fatalf("expected exactly 1 ISSUE-413 finding, got %d: %v", len(got), got)
			}
			if got[0] != tc.wantMessage {
				t.Errorf("message =\n\t%q\nwant\n\t%q", got[0], tc.wantMessage)
			}
		})
	}
}

// TestIssue203_DebugTrace flags jobs enabling CI_DEBUG_TRACE.
// The legacy Go control disables itself when forbiddenVariables is
// empty, so the Rego policy mirrors that contract: cfg must declare
// the list explicitly — there is no built-in default.
func TestIssue203_DebugTrace(t *testing.T) {
	cfg := map[string]any{
		"debugTrace": map[string]any{
			"forbiddenVariables": []string{"CI_DEBUG_TRACE", "CI_DEBUG_SERVICES"},
		},
	}
	runGitLabPolicyCases(t, "ISSUE-203", []policyCase{
		{"violation_debug_enabled.gitlab-ci.yml", []string{"deploy"}},
		{"clean.gitlab-ci.yml", nil},
	}, cfg)
}

// TestIssue411_UnverifiedScripts flags unverified inline script execution.
func TestIssue411_UnverifiedScripts(t *testing.T) {
	runGitLabPolicyCases(t, "ISSUE-411", []policyCase{
		{"violation_pipe_to_shell.gitlab-ci.yml", []string{"install"}},
		{"violation_base64_pipe_to_shell.gitlab-ci.yml", []string{"megalodon"}},
		{"violation_download_and_exec.gitlab-ci.yml", []string{"install"}},
		{"violation_redirect_exec.gitlab-ci.yml", []string{"deploy"}},
		// A heredoc marker on the same line as a curl|wget pipe-to-
		// shell must NOT shield the download — heredoc-as-camouflage
		// is still pipe-to-shell with the base repo's privileges.
		{"violation_curl_pipe_bash_with_heredoc.gitlab-ci.yml", []string{"bypass_attempt"}},
		// A verification keyword inside a quoted string is not a real
		// verification step — must still fire.
		{"violation_verify_keyword_in_string.gitlab-ci.yml", []string{"bypass"}},
		// Generic catch-all guard: a non-echo pipe into a shell still
		// fires after the issue #236 echo/printf exemption.
		{"violation_generic_pipe_to_shell.gitlab-ci.yml", []string{"fetch"}},
		// issue #236 guard: a curl hidden inside a quoted command
		// substitution ("$(curl ...)") is a real fetch and must fire
		// despite the leading echo — the exemption checks the raw line.
		{"violation_echo_quoted_curl_subst.gitlab-ci.yml", []string{"exfil"}},
		// A shell reading a fetched script through process substitution
		// (the Codecov bash uploader) or command substitution (the
		// Homebrew installer) runs it as surely as a pipe does.
		{"violation_shell_reads_fetched_script.gitlab-ci.yml", []string{"brew", "codecov"}},
		// Substitution feeding something other than a shell, or sitting
		// inside a quoted string, is not a fetch-and-execute.
		{"clean_substitution_without_shell.gitlab-ci.yml", nil},
		{"clean_checksum.gitlab-ci.yml", nil},
		// Regression for issue #236: echo/printf of in-workflow data
		// piped into an interpreter is not a remote fetch.
		{"clean_echo_var_pipe_python.gitlab-ci.yml", nil},
		// FP guards: pipe-to-shell substrings inside quoted strings.
		{"clean_pipe_inside_docstring.gitlab-ci.yml", nil},
		// FP guards: heredoc-to-shell is operator-authored in-tree
		// content, exempt only when there's no download on the line.
		{"clean_heredoc_to_shell.gitlab-ci.yml", nil},
		// The finding needs a network fetch whose body an interpreter
		// runs: a local pipe, a localhost fetch, a repository file run in
		// a container or a fetched body parsed as data is no finding.
		{"clean_local_pipes.gitlab-ci.yml", nil},
		{"violation_network_fetch_forms.gitlab-ci.yml", []string{"poetry_env_prefix", "stdin_args", "sudo_flags", "through_a_filter", "variable_url"}},
	}, nil)
}

// TestIssue411_UnverifiedScripts_TrustedBareHostname is a regression test for
// the bug where trustedUrls only matched https?:// URLs, so bare-hostname
// commands like `curl -sL firebase.tools | bash` were never suppressed.
func TestIssue411_UnverifiedScripts_TrustedBareHostname(t *testing.T) {
	cfg := map[string]any{
		"unverifiedScripts": map[string]any{
			"trustedUrls": []string{"firebase.tools", "firebase.tools/*"},
		},
	}
	runGitLabPolicyCases(t, "ISSUE-411", []policyCase{
		// Bare hostname in trustedUrls — must not fire.
		{"clean_trusted_bare_hostname.gitlab-ci.yml", nil},
		// Untrusted URL still fires even when trustedUrls is set.
		{"violation_pipe_to_shell.gitlab-ci.yml", []string{"install"}},
		// Decoy bypass: trusted hostname mentioned in a trailing echo on
		// the same line as a real curl|bash to an untrusted host must
		// still fire. Trust scopes to the curl/wget target.
		{"violation_trusted_hostname_decoy_in_echo.gitlab-ci.yml", []string{"install"}},
	}, cfg)
}

// TestIssue411_UnverifiedScripts_TrustedCommandSubstitution is a regression
// pinning that the trustedUrls exemption also applies to the command-
// substitution form (`bash -c "$(curl ...)"`, the Homebrew/Docker installer
// idiom), which fetches its URL from inside a quoted substitution that
// _visible_line strips for every other pattern.
func TestIssue411_UnverifiedScripts_TrustedCommandSubstitution(t *testing.T) {
	cfg := map[string]any{
		"unverifiedScripts": map[string]any{
			"trustedUrls": []string{"https://get.docker.com/*"},
		},
	}
	runGitLabPolicyCases(t, "ISSUE-411", []policyCase{
		// Allowlisted host via command substitution: must not fire.
		{"clean_trusted_command_substitution.gitlab-ci.yml", nil},
	}, cfg)
}

// TestIssue411_UnverifiedScripts_CommandSubstitutionShellFlags is a
// regression pinning that shell flags between the interpreter and `-c`
// must not evade the command-substitution rule, mirroring the process-
// substitution rule's own flag allowance. This covers a separate `-c`
// token (`bash -eu -c ...`) and `-c` bundled anywhere in a single flag
// token, trailing (`bash -euc ...`) or not (`bash -ce ...`, `-uce`,
// `-xce`): bash, sh, zsh, dash and ksh all read `c` anywhere in a
// short-flag bundle as "a command string follows", not only when it is
// the bundle's last letter. A bundle carrying no `c` at all (`-eu`) is
// a different, unrelated set of flags and stays out of this rule.
func TestIssue411_UnverifiedScripts_CommandSubstitutionShellFlags(t *testing.T) {
	runGitLabPolicyCases(t, "ISSUE-411", []policyCase{
		{"violation_command_substitution_with_flags.gitlab-ci.yml", []string{
			"flags_short", "flags_long", "flags_bundled", "flags_bundled_trailing_c",
			"flags_bundled_c_not_trailing", "flags_bundled_u_then_c_then_e", "flags_bundled_x_then_c_then_e",
		}},
		{"clean_bundled_flag_without_c.gitlab-ci.yml", nil},
	}, nil)
}

// TestIssue411_UnverifiedScripts_CommandSubstitutionTrustScopedToSubstitution
// is a regression pinning that the command-substitution trust scan reads
// only the text inside the $( ... ) span: a trailing comment naming an
// unrelated host must not defeat an allowlisted fetch, and an untrusted
// fetch inside the substitution must still fire despite the same comment.
func TestIssue411_UnverifiedScripts_CommandSubstitutionTrustScopedToSubstitution(t *testing.T) {
	cfg := map[string]any{
		"unverifiedScripts": map[string]any{
			"trustedUrls": []string{"https://get.docker.com/*"},
		},
	}
	runGitLabPolicyCases(t, "ISSUE-411", []policyCase{
		{"clean_trusted_command_substitution_trailing_comment.gitlab-ci.yml", nil},
		{"violation_untrusted_command_substitution_trailing_comment.gitlab-ci.yml", []string{"install"}},
	}, cfg)
}

// TestIssue411_UnverifiedScripts_CommandSubstitutionTrustEveryFetchSubstitution
// is a regression pinning that the command-substitution trust decision
// reads EVERY fetch-bearing substitution on the line, not just the first
// substitution it finds: a decoy substitution that only mentions a
// trusted host as plain text must not grant trust for a real fetch
// elsewhere on the line, a second untrusted fetch substitution must not
// be covered by a trusted one earlier on the line, a substitution that
// fetches nothing must not block trust for an actually-trusted fetch
// substitution elsewhere, and a fetch nested inside another substitution
// must still fire when its own target is untrusted.
func TestIssue411_UnverifiedScripts_CommandSubstitutionTrustEveryFetchSubstitution(t *testing.T) {
	cfg := map[string]any{
		"unverifiedScripts": map[string]any{
			// The bare "get.docker.com" pattern is included so a decoy
			// substitution's bare-hostname text (no scheme, no path) is
			// itself a trust match if a span scan ever reads it as the
			// fetch target: this proves the decoy is excluded because it
			// fetches nothing, not because its text happens to miss an
			// unrelated trust pattern.
			"trustedUrls": []string{"https://get.docker.com/*", "get.docker.com"},
		},
	}
	runGitLabPolicyCases(t, "ISSUE-411", []policyCase{
		{"violation_decoy_substitution_before_trusted_fetch.gitlab-ci.yml", []string{"install"}},
		{"violation_two_fetch_substitutions_one_untrusted.gitlab-ci.yml", []string{"install"}},
		{"clean_trusted_fetch_with_nonfetch_substitution.gitlab-ci.yml", nil},
		{"violation_nested_command_substitution.gitlab-ci.yml", []string{"install"}},
	}, cfg)
}

// TestIssue411_UnverifiedScripts_TrustReadsOnlyTheFetchCommandsOwnText is
// a regression pinning that the command-substitution trust scan reads
// each fetch command's own text, from the curl/wget word up to the next
// `;`, `|`, `&` or the end of the substitution, never text elsewhere in
// the span: a decoy `echo` of a trusted host does not launder a real
// fetch to an untrusted (or unresolvable) target that follows it, and an
// unrelated `echo` before a genuinely trusted fetch does not defeat it.
// Raw IPv4 targets are part of this same extraction, so a fetch whose
// only visible target is an IP is read on that IP, not ignored.
func TestIssue411_UnverifiedScripts_TrustReadsOnlyTheFetchCommandsOwnText(t *testing.T) {
	cfg := map[string]any{
		"unverifiedScripts": map[string]any{
			"trustedUrls": []string{"firebase.tools", "https://get.docker.com/*"},
		},
	}
	runGitLabPolicyCases(t, "ISSUE-411", []policyCase{
		{"violation_decoy_echo_then_untrusted_ip_fetch.gitlab-ci.yml", []string{"install"}},
		{"clean_trusted_fetch_with_unrelated_echo_before_it.gitlab-ci.yml", nil},
		{"violation_fetch_target_unresolvable.gitlab-ci.yml", []string{"install"}},
	}, cfg)
}

// TestIssue411_UnverifiedScripts_VisibleSinkTrustScopedToFetchCommand is a
// regression for the visible-line sink family reading its trust decision
// off the whole line instead of off each curl/wget command's own text,
// the same bug the substitution family already guards against above. A
// decoy hostname mentioned elsewhere on the line, whether in a leading
// echo or trailing after the pipe, must never grant trust to an
// untrusted fetch that runs right next to it, including one whose own
// visible target is a raw IP, or one whose real target is hidden behind
// a shell variable with only the decoy left in plain, unquoted text.
func TestIssue411_UnverifiedScripts_VisibleSinkTrustScopedToFetchCommand(t *testing.T) {
	cfg := map[string]any{
		"unverifiedScripts": map[string]any{
			"trustedUrls": []string{"firebase.tools"},
		},
	}
	runGitLabPolicyCases(t, "ISSUE-411", []policyCase{
		{"violation_visible_trust_scoped_to_fetch_command.gitlab-ci.yml", []string{
			"decoy_echo_then_untrusted_ip", "decoy_echo_then_untrusted_host", "decoy_after_pipe_real_target_in_variable",
		}},
	}, cfg)
}

// TestIssue411_UnverifiedScripts_VisibleSinkTrustNotDefeatedByUnrelatedToken
// is the false-positive half of the same fix: a genuinely trusted
// curl|bash must stay suppressed even when an unrelated hostname token
// rides later on the same line, outside the fetch command's own text
// (the piped shell's own argument, past the pipe that ends the fetch
// command).
func TestIssue411_UnverifiedScripts_VisibleSinkTrustNotDefeatedByUnrelatedToken(t *testing.T) {
	cfg := map[string]any{
		"unverifiedScripts": map[string]any{
			"trustedUrls": []string{"https://get.trusted.io/*"},
		},
	}
	runGitLabPolicyCases(t, "ISSUE-411", []policyCase{
		{"clean_trusted_visible_fetch_with_unrelated_token_after.gitlab-ci.yml", nil},
	}, cfg)
}

// TestIssue411_UnverifiedScripts_TrustIsOverTheUnionOfBothFetchKinds is a
// regression pinning that a trusted fetch of one kind (a visible-line
// pipe, or a command-substitution fetch) never suppresses an untrusted
// fetch of the other kind on the same line: the trust decision is made
// per sink, and a line carrying both kinds is exempt only when both of
// them are themselves trusted.
func TestIssue411_UnverifiedScripts_TrustIsOverTheUnionOfBothFetchKinds(t *testing.T) {
	cfg := map[string]any{
		"unverifiedScripts": map[string]any{
			"trustedUrls": []string{"https://get.docker.com/*"},
		},
	}
	runGitLabPolicyCases(t, "ISSUE-411", []policyCase{
		{"violation_mixed_trusted_substitution_and_untrusted_pipe.gitlab-ci.yml", []string{"install"}},
		{"violation_mixed_untrusted_substitution_and_trusted_pipe.gitlab-ci.yml", []string{"install"}},
		{"clean_mixed_line_both_kinds_trusted.gitlab-ci.yml", nil},
	}, cfg)
}

// TestIssue411_UnverifiedScripts_TrustIsDecidedPerSinkNotOverTheUnion is a
// regression for the exemption being granted over the UNION of a visible-
// line fetch target and a command-substitution fetch target, instead of
// per dangerous sink. A visible-line sink that extracts no fetch target
// of its own (the generic `| <shell>` catch-all, the Megalodon base64
// decode chain) was waved through whenever a trusted command-substitution
// fetch happened to sit on the same physical line, because the trusted
// substitution's target became the only member of the union. The fix
// decides trust separately for the visible-line sink family and the
// substitution sink family: a sink with no fetch target of its own is
// never trusted, whatever the other family on the line resolves to.
func TestIssue411_UnverifiedScripts_TrustIsDecidedPerSinkNotOverTheUnion(t *testing.T) {
	cfg := map[string]any{
		"unverifiedScripts": map[string]any{
			"trustedUrls": []string{"https://get.trusted.io/*"},
		},
	}
	runGitLabPolicyCases(t, "ISSUE-411", []policyCase{
		// A trusted substitution fetch alone, with no other sink on the
		// line, still exempts the line.
		{"clean_trusted_substitution_alone.gitlab-ci.yml", nil},
		// A trusted visible-line pipe alone, with no other sink on the
		// line, still exempts the line.
		{"clean_trusted_visible_pipe_alone.gitlab-ci.yml", nil},
		// The base64 decode chain extracts no fetch target of its own:
		// a trusted substitution on the same line must not launder it.
		{"violation_base64_chain_with_trusted_substitution.gitlab-ci.yml", []string{"install"}},
		// The generic catch-all extracts no fetch target of its own
		// either: same requirement.
		{"violation_catchall_pipe_with_trusted_substitution.gitlab-ci.yml", []string{"install"}},
	}, cfg)
}

// TestIssue411_UnverifiedScripts_LeadingCommandBeforeFetchInSubstitution is
// a regression pinning that a command substitution's fetch need not be the
// substitution's first token: a throwaway command before the real curl or
// wget (an empty-argument printf, a bare colon no-op) still runs the
// fetch once the substitution's output reaches `bash -c`, so it must
// still fire.
func TestIssue411_UnverifiedScripts_LeadingCommandBeforeFetchInSubstitution(t *testing.T) {
	runGitLabPolicyCases(t, "ISSUE-411", []policyCase{
		{"violation_leading_command_before_fetch_in_substitution.gitlab-ci.yml", []string{"printf_prefix", "colon_prefix"}},
	}, nil)
}

// TestIssue411_UnverifiedScripts_FetchAnywhereInTheExecutedString is a
// regression pinning that the `-c` and `eval` forms match when the fetch
// sits anywhere inside the string the shell actually executes, not only
// right after the flag: `bash -c "set -e; $(curl ...)"` runs `set -e`
// and the fetch as one command string, exactly as `bash -c "$(curl
// ...)"` alone does. A fetch OUTSIDE the quoted string (`bash -c "echo
// hi" && X=$(curl ...)`) is not this form's match: that substitution's
// output is only assigned to a variable, never handed to `-c` to
// execute.
func TestIssue411_UnverifiedScripts_FetchAnywhereInTheExecutedString(t *testing.T) {
	runGitLabPolicyCases(t, "ISSUE-411", []policyCase{
		{"violation_command_before_fetch_outside_substitution.gitlab-ci.yml", []string{
			"dollar_shell_c", "dollar_eval", "backtick_shell_c", "backtick_eval",
		}},
		{"clean_fetch_assigned_to_variable_outside_substitution.gitlab-ci.yml", nil},
	}, nil)
}

// TestIssue411_UnverifiedScripts_SubstitutionMustBeAtCommandPosition is a
// regression for a false positive on a common CI idiom: a command
// substitution inside the `-c`/`eval` string is a match only when it
// sits at command position (the string's start, or right after a `;`,
// `&`, `|`, a newline, `(` or `{`). A substitution that is the
// right-hand side of an assignment, or an argument to another command
// in the same string, is never run by `-c`/`eval` as the command
// itself, so these must not fire even though a fetch substitution sits
// inside the executed string.
func TestIssue411_UnverifiedScripts_SubstitutionMustBeAtCommandPosition(t *testing.T) {
	runGitLabPolicyCases(t, "ISSUE-411", []policyCase{
		{"clean_fetch_assigned_to_variable_inside_substitution.gitlab-ci.yml", nil},
		{"clean_fetch_assigned_to_variable_inside_substitution_single_quoted.gitlab-ci.yml", nil},
		{"clean_fetch_argument_inside_substitution.gitlab-ci.yml", nil},
		{"clean_fetch_assigned_to_variable_inside_eval_substitution.gitlab-ci.yml", nil},
	}, nil)
}

// TestIssue411_UnverifiedScripts_SubstitutionMustBeAtCommandPosition_GitHub
// is the GitHub-side mirror of the same false-positive regression.
func TestIssue411_UnverifiedScripts_SubstitutionMustBeAtCommandPosition_GitHub(t *testing.T) {
	runGitHubFixtureCases(t, "ISSUE-411", []struct {
		fixture      string
		expectedHits []string
	}{
		{"clean_fetch_assigned_to_variable_inside_substitution.yml", nil},
	})
}

// TestIssue411_UnverifiedScripts_EvalSourceAndBacktickForms is a regression
// pinning that the command-substitution and process-substitution rules
// also cover eval, the backtick form of command substitution, and the
// source/. builtins reading a process substitution: each one executes a
// network-fetched script exactly like the already-covered `<shell> -c
// "$( ... )"` and `<shell> <( ... )` forms.
func TestIssue411_UnverifiedScripts_EvalSourceAndBacktickForms(t *testing.T) {
	runGitLabPolicyCases(t, "ISSUE-411", []policyCase{
		{"violation_eval_source_backtick_forms.gitlab-ci.yml", []string{
			"eval_dollar",
			"eval_dollar_unquoted",
			"eval_backtick",
			"shell_backtick",
			"source_procsub",
			"dot_procsub",
		}},
	}, nil)
}

// TestIssue411_UnverifiedScripts_TrustedEvalAndBacktickCommandSubstitution
// is a regression pinning that the trustedUrls exemption reaches the new
// eval and backtick command-substitution forms the same way it already
// reaches the `<shell> -c "$( ... )"` form.
func TestIssue411_UnverifiedScripts_TrustedEvalAndBacktickCommandSubstitution(t *testing.T) {
	cfg := map[string]any{
		"unverifiedScripts": map[string]any{
			"trustedUrls": []string{"https://get.docker.com/*"},
		},
	}
	runGitLabPolicyCases(t, "ISSUE-411", []policyCase{
		{"clean_trusted_eval_and_backtick_command_substitution.gitlab-ci.yml", nil},
	}, cfg)
}

// TestIssue411_UnverifiedScripts_StdinAndHereStringForms is a regression
// pinning two more substitution-sink shapes, both equivalent to the
// already-covered `<shell> <( ... )` and `<shell> -c "$( ... )"` forms:
// a shell reading a fetched script through stdin redirected from a
// process substitution (`bash < <(curl ...)`), and through a here-string
// of a command substitution (`bash <<< "$(curl ...)"`, the unquoted and
// backtick variants). A plain stdin redirect from a file on disk, and a
// here-string fed to `cat` (not an interpreter), are not this rule's
// match.
func TestIssue411_UnverifiedScripts_StdinAndHereStringForms(t *testing.T) {
	runGitLabPolicyCases(t, "ISSUE-411", []policyCase{
		{"violation_stdin_redirect_process_substitution.gitlab-ci.yml", []string{"stdin_procsub"}},
		{"violation_herestring_command_substitution.gitlab-ci.yml", []string{
			"herestring_dollar", "herestring_dollar_unquoted", "herestring_backtick",
		}},
		{"clean_stdin_redirect_file.gitlab-ci.yml", nil},
		{"clean_herestring_non_interpreter.gitlab-ci.yml", nil},
	}, nil)
}

// TestIssue411_UnverifiedScripts_WrappedCodeForms is a regression for the
// false negative where a pipe-to-shell sits inside the plain quoted string
// handed to a shell's `-c` or to `eval`: `sh -c "curl evil | bash"` runs the
// pipe exactly as a bare `curl evil | bash` would, but the quoted string
// was stripped at _visible_line before the pipe-to-shell pattern ever saw
// it, and the substitution-sink patterns only recognize `$( ... )`,
// backtick, process-substitution and here-string shapes, none of which a
// plain quoted pipe is. A quoted string handed to something other than
// `-c`/`eval` (an echo of install instructions, a commit message) stays
// exempt, since it is never read back out of anything but those two forms.
func TestIssue411_UnverifiedScripts_WrappedCodeForms(t *testing.T) {
	runGitLabPolicyCases(t, "ISSUE-411", []policyCase{
		{"violation_wrapped_shell_c_pipe.gitlab-ci.yml", []string{
			"sh_c_double_quoted", "bash_c_single_quoted", "eval_double_quoted", "bash_euc_flags",
		}},
		// A quoted string that is NOT handed to -c or eval stays stripped
		// and is not a finding.
		{"clean_quoted_pipe_not_wrapped.gitlab-ci.yml", nil},
		// The wrapped content is read like a top-level line: a pipe that
		// only sits in a quoted literal inside it runs nothing, while a
		// quoted URL in a real pipe still does.
		{"clean_wrapped_code_quotes_a_pipe_literal.gitlab-ci.yml", nil},
		{"violation_wrapped_pipe_with_quoted_url.gitlab-ci.yml", []string{"quoted_url"}},
		// An interpreter that accepts its -c operand glued to the flag
		// (python does) runs it all the same: no space is required.
		{"violation_glued_c_operand.gitlab-ci.yml", []string{"glued_wrapped_pipe", "python_glued_substitution"}},
	}, nil)

	cfg := map[string]any{
		"unverifiedScripts": map[string]any{
			"trustedUrls": []string{"https://trusted.example/*"},
		},
	}
	runGitLabPolicyCases(t, "ISSUE-411", []policyCase{
		// An allowlisted host fetched from inside the wrapped form is
		// exempt the same way an allowlisted host fetched at top level is.
		{"clean_wrapped_trusted_host.gitlab-ci.yml", nil},
		// A process substitution whose fetch URL carries a nested
		// substitution is captured whole, so its host decides the trust.
		{"clean_trusted_process_substitution_nested.gitlab-ci.yml", nil},
		{"violation_untrusted_process_substitution_nested.gitlab-ci.yml", []string{"install"}},
	}, cfg)
}

// TestIssue411_UnverifiedScripts_WrappedCodeForms_GitHub is the GitHub-side
// mirror of the same wrapped-code false negative.
func TestIssue411_UnverifiedScripts_WrappedCodeForms_GitHub(t *testing.T) {
	runGitHubFixtureCases(t, "ISSUE-411", []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_wrapped_shell_c_pipe.yml", []string{"violation_wrapped_shell_c_pipe/bypass_attempt"}},
	})
}

// TestIssue411_UnverifiedScripts_TrustedBareHostname_GitHub is the GitHub-side
// regression for issue #214 (originally filed against GitHub Actions): a
// schemeless trustedUrls pattern must suppress curl|bash to that host, and
// must not be defeated by a decoy mention of the trusted host in an echo
// or `#` comment in the same `run:` block.
func TestIssue411_UnverifiedScripts_TrustedBareHostname_GitHub(t *testing.T) {
	cfg := map[string]any{
		"unverifiedScripts": map[string]any{
			"trustedUrls": []string{"firebase.tools", "firebase.tools/*"},
		},
	}
	runGitHubFixtureCasesWithConfig(t, "ISSUE-411", []struct {
		fixture      string
		expectedHits []string
	}{
		// Bare hostname trusted on GitHub: closes #214 on the platform
		// the bug was filed against.
		{"clean_trusted_bare_hostname.yml", nil},
		// Decoy in trailing echo on a different physical line of the
		// same `run:` block must still fire.
		{"violation_trusted_hostname_decoy_in_echo.yml", []string{"violation_trusted_hostname_decoy_in_echo/install"}},
		// Decoy in inline `#` comment on the curl line must still fire.
		{"violation_trusted_hostname_decoy_in_comment.yml", []string{"violation_trusted_hostname_decoy_in_comment/install"}},
	}, cfg)
}

// TestIssue411_UnverifiedScripts_TrustedHttpPrefixedHost is a regression for
// the over-eager filter that blocked real hostnames whose names start with
// `http` (httpbin.org, httpie.io, http-server.*) from being trusted.
func TestIssue411_UnverifiedScripts_TrustedHttpPrefixedHost(t *testing.T) {
	cfg := map[string]any{
		"unverifiedScripts": map[string]any{
			"trustedUrls": []string{"httpbin.org"},
		},
	}
	runGitHubFixtureCasesWithConfig(t, "ISSUE-411", []struct {
		fixture      string
		expectedHits []string
	}{
		{"clean_trusted_httpbin.yml", nil},
	}, cfg)
}

func TestIssue411_UnverifiedScripts_GitHub(t *testing.T) {
	runGitHubFixtureCases(t, "ISSUE-411", []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_megalodon.yml", []string{"violation_megalodon/run"}},
		{"violation_curl_pipe_bash.yml", []string{"violation_curl_pipe_bash/setup"}},
		// Heredoc-as-camouflage: a curl pipe-to-shell on a line that
		// also carries a `<<EOF` marker still fires.
		{"violation_curl_pipe_bash_with_heredoc.yml", []string{"violation_curl_pipe_bash_with_heredoc/bypass_attempt"}},
		// Verification-keyword-in-string bypass: putting `sha256sum`
		// inside a quoted echo must not exempt the line.
		{"violation_verify_keyword_in_string.yml", []string{"violation_verify_keyword_in_string/bypass"}},
		// Generic catch-all guard: a non-echo pipe into a shell still
		// fires after the issue #236 echo/printf exemption.
		{"violation_generic_pipe_to_shell.yml", []string{"violation_generic_pipe_to_shell/fetch"}},
		// issue #236 guard: curl hidden in a quoted command substitution
		// is a real fetch and must fire despite the leading echo.
		{"violation_echo_quoted_curl_subst.yml", []string{"violation_echo_quoted_curl_subst/exfil"}},
		{"clean_no_shell_pipes.yml", nil},
		// Regression for issue #236 (electron pgo-generation.yml):
		// echo/printf of in-workflow data piped into an interpreter
		// is not a remote fetch.
		{"clean_echo_var_pipe_python.yml", nil},
		// FP guards: pipe-to-shell substrings inside quoted strings
		// (instructional echo of install commands) must not fire.
		{"clean_pipe_inside_docstring.yml", nil},
		// FP guards: heredoc-to-shell with no download on the line is
		// operator-authored in-tree content.
		{"clean_heredoc_to_shell.yml", nil},
	})
}

// TestIssue403_IncludesOutdated flags includes whose ref differs from
// the resolved latest version.
func TestIssue403_IncludesOutdated(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		Includes: []ir.Include{
			{Kind: "component", Source: "plumber/base", Ref: "1.0.0", Current: "1.2.3"},
			{Kind: "component", Source: "plumber/other", Ref: "2.0.0", Current: "2.0.0"},
			{Kind: "local", Source: "ci/lint.yml"},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	hits := 0
	for _, f := range findings {
		if f.Code == "ISSUE-403" {
			hits++
		}
	}
	if hits != 1 {
		t.Fatalf("expected 1 ISSUE-403 finding, got %d", hits)
	}
}

// TestIssue403_IncludesOutdated_PartialSemver is a regression test for the bug
// where a partial semver ref like "@1" or "@1.2" was incorrectly reported as
// outdated when the latest version was "1.2.4". In GitLab component semantics,
// "@1" tracks the latest 1.x.x, so it is never out of date within that major.
func TestIssue403_IncludesOutdated_PartialSemver(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	cases := []struct {
		ref     string
		current string
		wantHit bool
	}{
		{"1", "1.2.4", false},    // major-only prefix, never outdated
		{"v1", "v1.2.4", false},  // v-prefixed major-only
		{"1.2", "1.2.4", false},  // major.minor prefix, never outdated
		{"1", "2.0.0", true},     // major changed — genuinely outdated
		{"1.0.0", "1.2.3", true}, // full semver — outdated as before
		// Numeric-prefix discriminator: a naive strings.HasPrefix would
		// suppress this because "1.20.4" textually starts with "1.2",
		// but @1.2 tracks the 1.2.x line which is behind 1.20.x. The
		// positional split-on-"." compare correctly returns "2" != "20"
		// and the finding fires.
		{"1.2", "1.20.4", true},
	}

	for _, c := range cases {
		t.Run(fmt.Sprintf("ref=%s/current=%s", c.ref, c.current), func(t *testing.T) {
			pipeline := &ir.NormalizedPipeline{
				Provider: ir.ProviderGitLab,
				Includes: []ir.Include{
					{Kind: "component", Source: "plumber/base", Ref: c.ref, Current: c.current},
				},
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			got := false
			for _, f := range findings {
				if f.Code == "ISSUE-403" {
					got = true
				}
			}
			if got != c.wantHit {
				t.Fatalf("ref=%s current=%s: wantHit=%v got=%v", c.ref, c.current, c.wantHit, got)
			}
		})
	}
}

// TestIssue501_BranchUnprotected flags branches matching a required
// name pattern that the provider reports as unprotected.
func TestIssue501_BranchUnprotected(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"branchMustBeProtected": map[string]any{
			"namePatterns":           []string{"release-*"},
			"defaultMustBeProtected": true,
		},
	}
	pipeline := &ir.NormalizedPipeline{
		Provider:      ir.ProviderGitLab,
		DefaultBranch: "main",
		Branches: []ir.Branch{
			{Name: "main", Protected: false},
			{Name: "release-1.0", Protected: false},
			{Name: "feature/foo", Protected: false},
			{Name: "main-protected", Protected: true}, // just noise
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	hits := 0
	for _, f := range findings {
		if f.Code == "ISSUE-501" {
			hits++
		}
	}
	if hits != 2 {
		t.Fatalf("expected 2 ISSUE-501 findings (main + release-1.0), got %d", hits)
	}
}

// countCode counts findings carrying the given code.
func countCode(findings []opaengine.Finding, code string) int {
	n := 0
	for _, f := range findings {
		if f.Code == code {
			n++
		}
	}
	return n
}

// TestIssue502_MRApprovalRulesMinApprovals flags merge-request approval rules
// that cover all protected branches yet require fewer approvals than the
// configured minimum. Rules scoped to specific branches are out of scope, and
// the rule abstains when the approvals listing was unreadable
// (MRApprovalRulesKnown=false), so a token that cannot read approvals reports
// not-evaluable rather than a false pass. Identity keys on the stable rule ID.
func TestIssue502_MRApprovalRulesMinApprovals(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"mergeRequestApprovalRulesMustRequireMinimumApprovals": map[string]any{
			"minimumRequiredApprovals": 2,
		},
	}

	// Positive: two named all-branches rules below the minimum (the explicit
	// flag, and the zero-scope form), an UNNAMED all-branches rule below the
	// minimum (GitLab API/auto-created rules can carry an empty name — it must
	// still be flagged, not silently skipped), one compliant all-branches rule,
	// and one scoped rule below the minimum that is out of scope.
	pipeline := &ir.NormalizedPipeline{
		Provider:             ir.ProviderGitLab,
		MRApprovalRulesKnown: true,
		MRApprovalRules: []ir.MRApprovalRule{
			{ID: "10", Name: "All-1", ApprovalsRequired: 1, AppliesToAllProtectedBranches: true},
			{ID: "20", Name: "All-zero-scope", ApprovalsRequired: 0, ProtectedBranchCount: 0},
			{ID: "30", Name: "Compliant", ApprovalsRequired: 3, AppliesToAllProtectedBranches: true},
			{ID: "40", Name: "Scoped", ApprovalsRequired: 0, ProtectedBranchCount: 2},
			{ID: "50", Name: "", ApprovalsRequired: 0, AppliesToAllProtectedBranches: true},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got := countCode(findings, "ISSUE-502"); got != 3 {
		t.Fatalf("expected 3 ISSUE-502 findings (incl. the unnamed rule), got %d", got)
	}
	assertSubjectKey(t, findings, "ISSUE-502", "approvalRuleId", []string{"10", "20", "50"})

	// The rendered sentence, not merely the count: both message helpers have a
	// branch this fixture is the only thing that reaches, and neither branch is
	// observable from the identity keys above (PR #484 review, test coverage).
	//   - _approvals: rule 10 requires exactly one approval, so the sentence
	//     has to read "1 approval", not "1 approvals".
	//   - _rule_subject: rule 50 has no name, so the sentence opens on a
	//     subject of its own rather than on an empty pair of backquotes. The
	//     corpus lint cannot see this one: rule 2 skips an empty data value,
	//     which is exactly the value this branch exists to handle.
	messageForRule := func(id string) string {
		t.Helper()
		for _, f := range findings {
			if f.Code == "ISSUE-502" && f.Data["approvalRuleId"] == id {
				return f.Message
			}
		}
		t.Fatalf("no ISSUE-502 finding for approval rule %q", id)
		return ""
	}
	if got := messageForRule("10"); !strings.Contains(got, "requires 1 approval,") {
		t.Errorf("a rule requiring one approval must read as the singular: %q", got)
	}
	if got := messageForRule("50"); !strings.HasPrefix(got, "An unnamed merge request approval rule requires") {
		t.Errorf("an unnamed rule must open on its own subject, never on an empty backquoted name: %q", got)
	}

	// Negative: every all-branches rule meets the minimum -> no findings.
	clean := &ir.NormalizedPipeline{
		Provider:             ir.ProviderGitLab,
		MRApprovalRulesKnown: true,
		MRApprovalRules: []ir.MRApprovalRule{
			{ID: "10", Name: "All", ApprovalsRequired: 2, AppliesToAllProtectedBranches: true},
		},
	}
	if f, _ := evaluateStrict(engine, context.Background(), clean, cfg); countCode(f, "ISSUE-502") != 0 {
		t.Fatalf("expected 0 ISSUE-502 findings when every covering rule meets the minimum")
	}

	// Abstain: listing unreadable (Known=false) -> not-evaluable, so no
	// findings even though a covering rule is below the minimum.
	unknown := &ir.NormalizedPipeline{
		Provider:             ir.ProviderGitLab,
		MRApprovalRulesKnown: false,
		MRApprovalRules: []ir.MRApprovalRule{
			{ID: "10", Name: "All", ApprovalsRequired: 0, AppliesToAllProtectedBranches: true},
		},
	}
	if f, _ := evaluateStrict(engine, context.Background(), unknown, cfg); countCode(f, "ISSUE-502") != 0 {
		t.Fatalf("expected 0 ISSUE-502 findings when the approvals listing is unreadable")
	}
}

// TestIssue503_MRApprovalSettingsCompliant flags a project whose
// merge-request approval settings fall short of the configured expectations
// (a singleton finding listing the deviations). Every expectation is
// optional: unset — and, platform-faithfully, explicit false — checks
// nothing. behaviorWhenCommitIsAdded is a minimum on the strictness ladder.
// The rule abstains when the settings could not be read (nil projection), so
// a token without scope reports not-evaluable rather than a false pass.
func TestIssue503_MRApprovalSettingsCompliant(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	allExpectations := map[string]any{
		"mergeRequestApprovalSettingsMustBeCompliant": map[string]any{
			"preventApprovalByAuthor":         true,
			"preventApprovalsByCommitters":    true,
			"preventEditingApprovalRulesInMR": true,
			"requireReAuthToApprove":          true,
			"behaviorWhenCommitIsAdded":       ir.MRApprovalBehaviorRemoveCodeOwnerApprovals,
		},
	}

	// Positive: everything unlocked -> ONE finding (singleton) naming every
	// deviating setting, the behavior ladder included.
	weak := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		MRApprovalSettings: &ir.MRApprovalSettings{
			BehaviorWhenCommitIsAdded: ir.MRApprovalBehaviorKeepApprovals,
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), weak, allExpectations)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got := countCode(findings, "ISSUE-503"); got != 1 {
		t.Fatalf("expected 1 ISSUE-503 finding (singleton), got %d", got)
	}
	for _, f := range findings {
		if f.Code != "ISSUE-503" {
			continue
		}
		devs, _ := f.Data["deviatingSettings"].([]any)
		if len(devs) != 5 {
			t.Fatalf("expected all 5 expectations deviating, got %v", f.Data["deviatingSettings"])
		}
		// The raw config-key names are the stable machine contract on
		// deviatingSettings; the message renders them as human prose.
		devKeys := map[string]bool{}
		for _, d := range devs {
			if s, ok := d.(string); ok {
				devKeys[s] = true
			}
		}
		for _, name := range []string{"behaviorWhenCommitIsAdded", "preventApprovalByAuthor", "requireReAuthToApprove", "preventApprovalsByCommitters", "preventEditingApprovalRulesInMR"} {
			if !devKeys[name] {
				t.Fatalf("deviatingSettings must include %q, got %v", name, devs)
			}
		}
		// The message reads as current-vs-expected prose, not raw config keys,
		// and the behaviour ladder is rendered as its human labels rather than
		// the API tokens (2026-09-22 review, message rule 5).
		for _, want := range []string{"authors can approve", "re-authentication", "approvals are kept when a commit is added (expected: removed for code owners)"} {
			if !strings.Contains(f.Message, want) {
				t.Fatalf("message should read as current-vs-expected prose containing %q, got %q", want, f.Message)
			}
		}
	}

	// Negative: a locked-down project meets every expectation, and an actual
	// behavior ABOVE the configured minimum (remove_all vs remove-code-owner
	// expected) is compliant, not a deviation.
	strict := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		MRApprovalSettings: &ir.MRApprovalSettings{
			PreventApprovalByAuthor:         true,
			PreventApprovalsByCommitters:    true,
			PreventEditingApprovalRulesInMR: true,
			RequireReAuthToApprove:          true,
			BehaviorWhenCommitIsAdded:       ir.MRApprovalBehaviorRemoveAllApprovals,
		},
	}
	if f, _ := evaluateStrict(engine, context.Background(), strict, allExpectations); countCode(f, "ISSUE-503") != 0 {
		t.Fatal("expected 0 ISSUE-503 findings when every expectation is met")
	}

	// Negative: no expectations configured -> nothing is checked, even on a
	// fully unlocked project. An explicit false is the same as unset
	// (platform-faithful: there is no "expect the unsafe setting" mode).
	noExpectations := map[string]any{
		"mergeRequestApprovalSettingsMustBeCompliant": map[string]any{
			"preventApprovalByAuthor": false,
		},
	}
	if f, _ := evaluateStrict(engine, context.Background(), weak, noExpectations); countCode(f, "ISSUE-503") != 0 {
		t.Fatal("expected 0 ISSUE-503 findings with no (or explicit-false) expectations")
	}

	// Positive: only the behavior expectation set, project keeps approvals ->
	// exactly that one deviation.
	behaviorOnly := map[string]any{
		"mergeRequestApprovalSettingsMustBeCompliant": map[string]any{
			"behaviorWhenCommitIsAdded": ir.MRApprovalBehaviorRemoveAllApprovals,
		},
	}
	f, err := evaluateStrict(engine, context.Background(), weak, behaviorOnly)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if countCode(f, "ISSUE-503") != 1 {
		t.Fatal("expected 1 ISSUE-503 finding for the behavior ladder alone")
	}
	for _, fd := range f {
		if fd.Code != "ISSUE-503" {
			continue
		}
		if devs, _ := fd.Data["deviatingSettings"].([]any); len(devs) != 1 || devs[0] != "behaviorWhenCommitIsAdded" {
			t.Fatalf("expected the single behaviorWhenCommitIsAdded deviation, got %v", fd.Data["deviatingSettings"])
		}
	}

	// Abstain: settings unreadable (nil projection, the 401/403 case) -> no
	// findings even though every expectation is set: not-evaluable, not a pass.
	unknown := &ir.NormalizedPipeline{Provider: ir.ProviderGitLab}
	if f, _ := evaluateStrict(engine, context.Background(), unknown, allExpectations); countCode(f, "ISSUE-503") != 0 {
		t.Fatal("expected 0 ISSUE-503 findings when the settings could not be read")
	}
}

// TestIssue506_MRSettingsCompliant flags a project whose merge-request/merge
// settings do not exactly match the configured expectations. Every expectation
// is optional (unset = not checked); a set expectation must equal the project's
// actual value.
func TestIssue506_MRSettingsCompliant(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	// Positive: three configured expectations diverge (merge method, merge
	// trains, remove-source-branch); squashOption is not configured, so the
	// project's differing squash value is NOT a deviation.
	cfg := map[string]any{
		"mergeRequestSettingsMustBeCompliant": map[string]any{
			"mergeMethod":                  "ff",
			"mergeTrainsEnabled":           true,
			"removeSourceBranchAfterMerge": true,
		},
	}
	deviating := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		MRSettings: &ir.MRSettings{
			MergeMethod:                  "merge", // != ff
			SquashOption:                 "never", // not checked
			MergeTrainsEnabled:           false,   // != true
			RemoveSourceBranchAfterMerge: false,   // != true
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), deviating, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got := countCode(findings, "ISSUE-506"); got != 1 {
		t.Fatalf("expected 1 ISSUE-506 finding (singleton), got %d", got)
	}
	for _, f := range findings {
		if f.Code != "ISSUE-506" {
			continue
		}
		devKeys := map[string]bool{}
		for _, d := range f.Data["deviatingSettings"].([]any) {
			if s, ok := d.(string); ok {
				devKeys[s] = true
			}
		}
		for _, want := range []string{"mergeMethod", "mergeTrainsEnabled", "removeSourceBranchAfterMerge"} {
			if !devKeys[want] {
				t.Errorf("deviatingSettings must include %q, got %v", want, f.Data["deviatingSettings"])
			}
		}
		if devKeys["squashOption"] {
			t.Errorf("squashOption is not configured, must not deviate: %v", f.Data["deviatingSettings"])
		}
		// The message reads as current-vs-expected prose with the labels GitLab
		// itself shows, never the API enum values (2026-09-22 review, rule 5).
		for _, want := range []string{`Merge method is "Merge commit" (expected "Fast-forward merge")`, "Merge trains are disabled (expected enabled)"} {
			if !strings.Contains(f.Message, want) {
				t.Errorf("message should read as current-vs-expected prose containing %q, got %q", want, f.Message)
			}
		}
	}

	// The squash clause, which nothing else in the corpus renders: the fixture
	// above leaves squashOption unconfigured on purpose, so the enum labels
	// went unchecked until the message-style lint started requiring every
	// allowlisted clause to be rendered (PR #484 review). Both sides are
	// GitLab API tokens, and both have to read as the labels GitLab's own
	// settings page shows: "never" is Never, "default_off" is
	// Allow, off by default.
	squashCfg := map[string]any{
		"mergeRequestSettingsMustBeCompliant": map[string]any{"squashOption": "default_off"},
	}
	squashDeviating := &ir.NormalizedPipeline{
		Provider:   ir.ProviderGitLab,
		MRSettings: &ir.MRSettings{SquashOption: "never"},
	}
	squashFindings, err := evaluateStrict(engine, context.Background(), squashDeviating, squashCfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got := countCode(squashFindings, "ISSUE-506"); got != 1 {
		t.Fatalf("expected 1 ISSUE-506 finding for the squash deviation, got %d", got)
	}
	for _, f := range squashFindings {
		if f.Code != "ISSUE-506" {
			continue
		}
		const wantClause = `Squash is "Never" (expected "Allow, off by default")`
		if !strings.Contains(f.Message, wantClause) {
			t.Errorf("the squash clause must render both sides as GitLab's own labels, want %q in %q", wantClause, f.Message)
		}
	}

	// Every subject label and every enum value the rule can render, in one
	// projection where all eight settings deviate at once. Four of the eight
	// subjects (merged results pipelines, merging on a skipped pipeline,
	// resolving outdated diff discussions, printing the merge request link)
	// and three of the seven enum labels (Rebase and merge, Always, Allow, on
	// by default) reached no fixture before this case, so their wording was
	// never held to the message rules (PR #484 re-review). The lint's
	// messageBranches manifest keeps it that way: each of these is an entry
	// there, and an entry the corpus stops rendering is a failure.
	allCfg := map[string]any{
		"mergeRequestSettingsMustBeCompliant": map[string]any{
			"mergeMethod":                     "ff",
			"squashOption":                    "default_on",
			"mergePipelinesEnabled":           true,
			"mergeTrainsEnabled":              true,
			"allowMergeOnSkippedPipeline":     true,
			"resolveOutdatedDiffDiscussions":  true,
			"printingMergeRequestLinkEnabled": true,
			"removeSourceBranchAfterMerge":    true,
		},
	}
	allDeviating := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		MRSettings: &ir.MRSettings{
			MergeMethod:  "rebase_merge",
			SquashOption: "always",
			// Every boolean false against a configured true. None of these
			// carries omitempty in the IR, so each one reaches the projection
			// and deviates rather than being dropped.
		},
	}
	allFindings, err := evaluateStrict(engine, context.Background(), allDeviating, allCfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got := countCode(allFindings, "ISSUE-506"); got != 1 {
		t.Fatalf("expected 1 ISSUE-506 finding for the all-settings deviation, got %d", got)
	}
	for _, f := range allFindings {
		if f.Code != "ISSUE-506" {
			continue
		}
		for _, want := range []string{
			`Merge method is "Rebase and merge" (expected "Fast-forward merge")`,
			`Squash is "Always" (expected "Allow, on by default")`,
			"Merged results pipelines are disabled (expected enabled)",
			"Merge trains are disabled (expected enabled)",
			"Merging on a skipped pipeline is disabled (expected enabled)",
			"Resolving outdated diff discussions is disabled (expected enabled)",
			"Printing the merge request link on push is disabled (expected enabled)",
			"Removing the source branch after merge is disabled (expected enabled)",
		} {
			if !strings.Contains(f.Message, want) {
				t.Errorf("missing clause %q in %q", want, f.Message)
			}
		}
	}

	// Negative: every configured expectation matches -> no finding.
	compliant := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		MRSettings: &ir.MRSettings{
			MergeMethod:                  "ff",
			SquashOption:                 "never",
			MergeTrainsEnabled:           true,
			RemoveSourceBranchAfterMerge: true,
		},
	}
	if f, _ := evaluateStrict(engine, context.Background(), compliant, cfg); countCode(f, "ISSUE-506") != 0 {
		t.Fatal("expected 0 ISSUE-506 findings when every configured expectation matches")
	}

	// Negative: no expectations configured -> nothing to check, no finding even
	// though the project settings are all set.
	noCfg := map[string]any{"mergeRequestSettingsMustBeCompliant": map[string]any{}}
	if f, _ := evaluateStrict(engine, context.Background(), deviating, noCfg); countCode(f, "ISSUE-506") != 0 {
		t.Fatal("expected 0 ISSUE-506 findings when no expectation is configured")
	}

	// Abstain: settings unreadable (nil projection) -> no finding: not-evaluable.
	unknown := &ir.NormalizedPipeline{Provider: ir.ProviderGitLab}
	if f, _ := evaluateStrict(engine, context.Background(), unknown, cfg); countCode(f, "ISSUE-506") != 0 {
		t.Fatal("expected 0 ISSUE-506 findings when the settings could not be read")
	}
}

// The two merge gates of 2026-12-02 deviate like any other setting and render
// with GitLab's own labels.
func TestIssue506_MergeGates(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"mergeRequestSettingsMustBeCompliant": map[string]any{
			"pipelinesMustSucceed":     true,
			"allThreadsMustBeResolved": true,
		},
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		MRSettings: &ir.MRSettings{
			PipelinesMustSucceed:     false,
			AllThreadsMustBeResolved: true,
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got := countCode(findings, "ISSUE-506"); got != 1 {
		t.Fatalf("expected 1 ISSUE-506 finding, got %d", got)
	}
	for _, f := range findings {
		if f.Code != "ISSUE-506" {
			continue
		}
		devs := fmt.Sprint(f.Data["deviatingSettings"])
		if !strings.Contains(devs, "pipelinesMustSucceed") || strings.Contains(devs, "allThreadsMustBeResolved") {
			t.Errorf("deviatingSettings = %s, want only pipelinesMustSucceed", devs)
		}
		if want := "Pipelines must succeed is disabled (expected enabled)"; !strings.Contains(f.Message, want) {
			t.Errorf("message %q lacks %q", f.Message, want)
		}
	}

	// The second gate deviating alone renders its own clause (this also keeps
	// the message-style corpus lint rendering both subjects).
	pipeline.MRSettings = &ir.MRSettings{PipelinesMustSucceed: true, AllThreadsMustBeResolved: false}
	findings, err = evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got := countCode(findings, "ISSUE-506"); got != 1 {
		t.Fatalf("expected 1 ISSUE-506 finding for the threads gate, got %d", got)
	}
	for _, f := range findings {
		if f.Code == "ISSUE-506" {
			if want := "All threads must be resolved is disabled (expected enabled)"; !strings.Contains(f.Message, want) {
				t.Errorf("message %q lacks %q", f.Message, want)
			}
		}
	}
}

// TestIssue504_MRApprovalRulesCoverAllBranches flags a project where no
// approval rule applies to all protected branches (a singleton finding). It
// fires on zero rules too (no coverage at all), matching the legacy control,
// and abstains when the listing was unreadable.
func TestIssue504_MRApprovalRulesCoverAllBranches(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	// Positive: rules exist but none covers all protected branches.
	pipeline := &ir.NormalizedPipeline{
		Provider:             ir.ProviderGitLab,
		MRApprovalRulesKnown: true,
		MRApprovalRules: []ir.MRApprovalRule{
			{ID: "10", Name: "Scoped-a", ApprovalsRequired: 2, ProtectedBranchCount: 1},
			{ID: "20", Name: "Scoped-b", ApprovalsRequired: 2, ProtectedBranchCount: 3},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got := countCode(findings, "ISSUE-504"); got != 1 {
		t.Fatalf("expected 1 ISSUE-504 finding, got %d", got)
	}

	// Positive: zero rules is also a finding — no rule covers all protected
	// branches, so the gate is absent.
	empty := &ir.NormalizedPipeline{Provider: ir.ProviderGitLab, MRApprovalRulesKnown: true}
	if f, _ := evaluateStrict(engine, context.Background(), empty, nil); countCode(f, "ISSUE-504") != 1 {
		t.Fatalf("expected 1 ISSUE-504 finding when no approval rule is defined")
	}

	// Negative: at least one rule covers all protected branches -> no finding.
	covered := &ir.NormalizedPipeline{
		Provider:             ir.ProviderGitLab,
		MRApprovalRulesKnown: true,
		MRApprovalRules: []ir.MRApprovalRule{
			{ID: "10", Name: "All", ApprovalsRequired: 2, AppliesToAllProtectedBranches: true},
			{ID: "20", Name: "Scoped", ApprovalsRequired: 2, ProtectedBranchCount: 1},
		},
	}
	if f, _ := evaluateStrict(engine, context.Background(), covered, nil); countCode(f, "ISSUE-504") != 0 {
		t.Fatalf("expected 0 ISSUE-504 findings when a rule covers all protected branches")
	}

	// Positive: an "All branches" rule (no branch scope — flag off, zero
	// protected-branch count) is deliberately NOT counted as covering all
	// protected branches. 504 targets the explicit "all protected branches"
	// flag only, matching the legacy platform; blanket all-branches coverage is
	// a separate concern. A project whose only rule is "All branches" still
	// fires 504. (Contrast ISSUE-502, which does accept a zero-scope rule.)
	allBranchesOnly := &ir.NormalizedPipeline{
		Provider:             ir.ProviderGitLab,
		MRApprovalRulesKnown: true,
		MRApprovalRules: []ir.MRApprovalRule{
			{ID: "30", Name: "All branches", ApprovalsRequired: 2, AppliesToAllProtectedBranches: false, ProtectedBranchCount: 0},
		},
	}
	if f, _ := evaluateStrict(engine, context.Background(), allBranchesOnly, nil); countCode(f, "ISSUE-504") != 1 {
		t.Fatalf("expected 1 ISSUE-504 finding: an \"All branches\" rule is not the explicit all-protected-branches flag (legacy-faithful)")
	}

	// Abstain: listing unreadable -> not-evaluable.
	unknown := &ir.NormalizedPipeline{Provider: ir.ProviderGitLab, MRApprovalRulesKnown: false}
	if f, _ := evaluateStrict(engine, context.Background(), unknown, nil); countCode(f, "ISSUE-504") != 0 {
		t.Fatalf("expected 0 ISSUE-504 findings when the approvals listing is unreadable")
	}
}

// TestIssue201_CicdVariableUnprotected flags settings CI/CD variables that are
// not protected. These are settings-level findings (no file/job); identity is
// the variable's name/type/environment. The rule abstains when the settings
// listing was unreadable (SettingsVariablesKnown=false), so a token without
// variable-read scope reports not-evaluable rather than a false pass.
func TestIssue201_CicdVariableUnprotected(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	// Positive: two unprotected variables, one protected (noise).
	pipeline := &ir.NormalizedPipeline{
		Provider:               ir.ProviderGitLab,
		SettingsVariablesKnown: true,
		SettingsVariables: []ir.SettingsVariable{
			{Name: "AWS_KEY", Type: "env_var", Environment: "*", Protected: false, Masked: true},
			{Name: "DEPLOY_TOKEN", Type: "env_var", Environment: "production", Protected: false, Masked: true},
			{Name: "SAFE", Type: "env_var", Environment: "*", Protected: true, Masked: true},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got := countCode(findings, "ISSUE-201"); got != 2 {
		t.Fatalf("expected 2 ISSUE-201 findings, got %d", got)
	}
	assertSubjectKey(t, findings, "ISSUE-201", "variableName", []string{"AWS_KEY", "DEPLOY_TOKEN"})
	assertSubjectKey(t, findings, "ISSUE-201", "environment", []string{"*", "production"})

	// Negative: everything protected -> no findings.
	clean := &ir.NormalizedPipeline{
		Provider:               ir.ProviderGitLab,
		SettingsVariablesKnown: true,
		SettingsVariables: []ir.SettingsVariable{
			{Name: "SAFE", Type: "env_var", Environment: "*", Protected: true, Masked: true},
		},
	}
	if f, _ := evaluateStrict(engine, context.Background(), clean, nil); countCode(f, "ISSUE-201") != 0 {
		t.Fatalf("expected 0 ISSUE-201 findings when all variables are protected")
	}

	// Abstain: listing unreadable (Known=false) -> not-evaluable, so no
	// findings even though a variable is unprotected.
	unknown := &ir.NormalizedPipeline{
		Provider:               ir.ProviderGitLab,
		SettingsVariablesKnown: false,
		SettingsVariables: []ir.SettingsVariable{
			{Name: "AWS_KEY", Type: "env_var", Environment: "*", Protected: false},
		},
	}
	if f, _ := evaluateStrict(engine, context.Background(), unknown, nil); countCode(f, "ISSUE-201") != 0 {
		t.Fatalf("expected 0 ISSUE-201 findings when the settings listing is unreadable")
	}
}

// TestIssue202_CicdVariableUnmasked flags settings CI/CD variables that are
// not masked (their values print in job logs). Same collector, identity, and
// abstain semantics as ISSUE-201.
func TestIssue202_CicdVariableUnmasked(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	// Positive: one unmasked variable, one masked (noise).
	pipeline := &ir.NormalizedPipeline{
		Provider:               ir.ProviderGitLab,
		SettingsVariablesKnown: true,
		SettingsVariables: []ir.SettingsVariable{
			{Name: "PLAINTEXT_TOKEN", Type: "env_var", Environment: "*", Protected: true, Masked: false},
			{Name: "MASKED", Type: "env_var", Environment: "*", Protected: true, Masked: true},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got := countCode(findings, "ISSUE-202"); got != 1 {
		t.Fatalf("expected 1 ISSUE-202 finding, got %d", got)
	}
	assertSubjectKey(t, findings, "ISSUE-202", "variableName", []string{"PLAINTEXT_TOKEN"})

	// Negative: everything masked -> no findings.
	clean := &ir.NormalizedPipeline{
		Provider:               ir.ProviderGitLab,
		SettingsVariablesKnown: true,
		SettingsVariables: []ir.SettingsVariable{
			{Name: "MASKED", Type: "env_var", Environment: "*", Protected: true, Masked: true},
		},
	}
	if f, _ := evaluateStrict(engine, context.Background(), clean, nil); countCode(f, "ISSUE-202") != 0 {
		t.Fatalf("expected 0 ISSUE-202 findings when all variables are masked")
	}

	// Negative: file-type variables cannot be masked in GitLab, so an unmasked
	// file variable is an unfixable false positive and must NOT fire. Only the
	// env_var here is flagged. Case-insensitive: the GraphQL enum form "FILE" is
	// excluded the same as "file".
	fileVars := &ir.NormalizedPipeline{
		Provider:               ir.ProviderGitLab,
		SettingsVariablesKnown: true,
		SettingsVariables: []ir.SettingsVariable{
			{Name: "KUBECONFIG", Type: "file", Environment: "*", Protected: true, Masked: false},
			{Name: "TLS_KEY", Type: "FILE", Environment: "*", Protected: true, Masked: false},
			{Name: "PLAINTEXT_TOKEN", Type: "env_var", Environment: "*", Protected: true, Masked: false},
		},
	}
	if f, _ := evaluateStrict(engine, context.Background(), fileVars, nil); countCode(f, "ISSUE-202") != 1 {
		t.Fatalf("expected exactly 1 ISSUE-202 finding: file-type variables cannot be masked and must be skipped, only the env_var counts")
	}

	// Abstain: listing unreadable -> not-evaluable.
	unknown := &ir.NormalizedPipeline{
		Provider:               ir.ProviderGitLab,
		SettingsVariablesKnown: false,
		SettingsVariables: []ir.SettingsVariable{
			{Name: "PLAINTEXT_TOKEN", Type: "env_var", Environment: "*", Masked: false},
		},
	}
	if f, _ := evaluateStrict(engine, context.Background(), unknown, nil); countCode(f, "ISSUE-202") != 0 {
		t.Fatalf("expected 0 ISSUE-202 findings when the settings listing is unreadable")
	}
}

// TestIssue505_BranchNonCompliant flags protected branches whose
// settings fail to meet the declared minimum bar.
func TestIssue505_BranchNonCompliant(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"branchMustBeProtected": map[string]any{
			"namePatterns":              []string{"main", "low-push"},
			"allowForcePush":            false,
			"codeOwnerApprovalRequired": true,
			"minPushAccessLevel":        40,
			"minMergeAccessLevel":       40,
		},
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		Branches: []ir.Branch{
			// main: force push + code owner failures only — push/merge match policy.
			{Name: "main", Protected: true, AllowForcePush: true, MinPushAccessLevel: 40, MinMergeAccessLevel: 40, ProtectionDetailsKnown: true},
			{Name: "compliant", Protected: true, CodeOwnerApprovalRequired: true, MinPushAccessLevel: 40, MinMergeAccessLevel: 40, ProtectionDetailsKnown: true},
			// low-push: push level 30 < 40 (more permissive than required).
			{Name: "low-push", Protected: true, CodeOwnerApprovalRequired: true, MinPushAccessLevel: 30, MinMergeAccessLevel: 40, ProtectionDetailsKnown: true},
			{Name: "unprotected", Protected: false},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	hits := map[string]bool{}
	issue505ByBranch := map[string]opaengine.Finding{}
	for _, f := range findings {
		if f.Code == "ISSUE-505" {
			branch, _ := f.Data["branchName"].(string)
			if issue505ByBranch[branch].Code != "" {
				t.Fatalf("expected at most one ISSUE-505 per branch, got duplicate for %q", branch)
			}
			issue505ByBranch[branch] = f
			hits[branch] = true
		}
	}
	if !hits["main"] || !hits["low-push"] {
		t.Fatalf("expected main and low-push flagged, got %v", hits)
	}
	mainF := issue505ByBranch["main"]
	if !strings.Contains(mainF.Message, "main") || !strings.Contains(mainF.Message, "non-compliant") {
		t.Fatalf("unexpected ISSUE-505 message for main: %q", mainF.Message)
	}
	raw, _ := mainF.Data["reasons"].([]interface{})
	if len(raw) != 2 {
		t.Fatalf("expected 2 sub-reasons for main, got %v (Data=%v)", raw, mainF.Data)
	}
	// The reason strings themselves, not merely how many there are. These are
	// prose a reader sees under the headline on the issues page, and the count
	// does not move when their wording does: the force-push reason lost its
	// "(should be disabled)" fix guidance in this branch and nothing noticed
	// (PR #484 re-review). The corpus lint now reads these too, so this
	// assertion pins the exact text and the lint holds any future wording to
	// the same sentence rules as a message.
	wantReasons := map[string]bool{
		"Force push is allowed":               false,
		"Code owner approval is not required": false,
	}
	for _, r := range toStringSlice(mainF.Data["reasons"]) {
		if _, known := wantReasons[r]; !known {
			t.Errorf("unexpected ISSUE-505 reason for main: %q", r)
			continue
		}
		wantReasons[r] = true
	}
	for reason, seen := range wantReasons {
		if !seen {
			t.Errorf("missing ISSUE-505 reason for main: %q (got %v)", reason, toStringSlice(mainF.Data["reasons"]))
		}
	}
	if hits["compliant"] || hits["unprotected"] {
		t.Fatalf("unexpected flag on compliant/unprotected: %v", hits)
	}
	assertSubjectKey(t, findings, "ISSUE-505", "branchName", []string{"main", "low-push"})
	assertNoJob(t, findings, "ISSUE-505")
}

// TestIssue505_AccessLevelStrictestPolicy: GitLab access level 0 = "No one".
// When policy sets min*AccessLevel: 0, any non-zero branch level is too
// permissive and should fire (legacy parity).
func TestIssue505_AccessLevelStrictestPolicy(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"branchMustBeProtected": map[string]any{
			"namePatterns":        []string{"main"},
			"minPushAccessLevel":  0,
			"minMergeAccessLevel": 0,
		},
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		Branches: []ir.Branch{
			{Name: "main", Protected: true, MinPushAccessLevel: 40, MinMergeAccessLevel: 40, ProtectionDetailsKnown: true},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	reasons := toStringSlice(findings[0].Data["reasons"])
	want := map[string]bool{
		"Merge access level 40 is more permissive than the configured 0": false,
		"Push access level 40 is more permissive than the configured 0":  false,
	}
	for _, r := range reasons {
		if _, ok := want[r]; ok {
			want[r] = true
		}
	}
	for k, hit := range want {
		if !hit {
			t.Fatalf("missing reason %q in %v", k, reasons)
		}
	}
}

// TestIssue505_AccessLevelSkipsWhenIRZero: legacy guard — when GitLab does
// not report a level (cur == 0), no access-level finding is emitted, even if
// policy requires a positive minimum.
func TestIssue505_AccessLevelSkipsWhenIRZero(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"branchMustBeProtected": map[string]any{
			"namePatterns":        []string{"main"},
			"minPushAccessLevel":  40,
			"minMergeAccessLevel": 40,
		},
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		Branches: []ir.Branch{
			{Name: "main", Protected: true, ProtectionDetailsKnown: true},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	for _, f := range findings {
		if f.Code != "ISSUE-505" {
			continue
		}
		for _, r := range toStringSlice(f.Data["reasons"]) {
			if strings.Contains(r, "access level") {
				t.Fatalf("did not expect access-level reason when IR is 0: %q", r)
			}
		}
	}
}

func toStringSlice(raw any) []string {
	switch v := raw.(type) {
	case []string:
		return v
	case []interface{}:
		out := make([]string, 0, len(v))
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// TestIssue505_DetailUnknownAbstainsButIssue501StillFires is the
// regression for the GitHub asymmetry: a branch listed as
// `protected: true` whose protection-detail fetch returned 403
// (token lacks Administration:read) MUST NOT trigger ISSUE-505.
// AllowForcePush / CodeOwnerApprovalRequired stay at the Go zero
// values which look identical to "force push allowed AND no
// code-owner approval required" — without the
// ProtectionDetailsKnown gate the rule would fire two false-
// positive reasons on every read-only-token branch. ISSUE-501
// (branch_unprotected) is unaffected because it only consults
// the authoritative `Protected` field from the listing.
func TestIssue505_DetailUnknownAbstainsButIssue501StillFires(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"branchMustBeProtected": map[string]any{
			"namePatterns":              []string{"main", "feature"},
			"defaultMustBeProtected":    true,
			"allowForcePush":            false,
			"codeOwnerApprovalRequired": true,
		},
	}
	pipeline := &ir.NormalizedPipeline{
		Provider:      ir.ProviderGitHub,
		DefaultBranch: "main",
		Branches: []ir.Branch{
			// main: protected, but no admin scope so detail is unknown.
			// MUST NOT fire ISSUE-505 (zero defaults are not authoritative).
			{Name: "main", Protected: true, ProtectionDetailsKnown: false},
			// feature: unprotected. MUST fire ISSUE-501 even though
			// detail is unknown for the protected siblings.
			{Name: "feature", Protected: false},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	saw501, saw505 := 0, 0
	for _, f := range findings {
		switch f.Code {
		case "ISSUE-501":
			if name, _ := f.Data["branchName"].(string); name != "feature" {
				t.Fatalf("ISSUE-501 should target the unprotected branch, got %q", name)
			}
			saw501++
		case "ISSUE-505":
			saw505++
		}
	}
	if saw501 != 1 {
		t.Errorf("expected 1 ISSUE-501 (feature), got %d", saw501)
	}
	if saw505 != 0 {
		t.Errorf("expected 0 ISSUE-505 when ProtectionDetailsKnown=false, got %d", saw505)
	}
	assertSubjectKey(t, findings, "ISSUE-501", "branchName", []string{"feature"})
	assertNoJob(t, findings, "ISSUE-501")
}

// TestIssue505_NotInPolicyScope ensures ISSUE-501 scope matches ISSUE-505:
// a protected but misconfigured branch that does not match namePatterns and
// is not the default branch when defaultMustBeProtected is false produces no ISSUE-505.
func TestIssue505_NotInPolicyScope(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"branchMustBeProtected": map[string]any{
			"defaultMustBeProtected": false,
			"namePatterns":           []string{"master", "release/*"},
			"allowForcePush":         false,
		},
	}
	pipeline := &ir.NormalizedPipeline{
		Provider:      ir.ProviderGitLab,
		DefaultBranch: "main",
		Branches: []ir.Branch{
			{Name: "main", Protected: true, AllowForcePush: true, ProtectionDetailsKnown: true},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	for _, f := range findings {
		if f.Code == "ISSUE-505" {
			t.Fatalf("expected no ISSUE-505 when main is out of policy scope, got %+v", f)
		}
	}
}

// TestIssue404_IncludesForbiddenVersion flags includes pinned to a
// forbidden version.
func TestIssue404_IncludesForbiddenVersion(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"includesForbiddenVersions": map[string]any{
			"forbiddenVersions":               []string{"dev"},
			"defaultBranchIsForbiddenVersion": true,
		},
	}
	pipeline := &ir.NormalizedPipeline{
		Provider:      ir.ProviderGitLab,
		DefaultBranch: "main",
		Includes: []ir.Include{
			{Kind: "component", Source: "plumber/a", Ref: "dev"},
			{Kind: "component", Source: "plumber/b", Ref: "main"},
			{Kind: "component", Source: "plumber/c", Ref: "1.0.0"},
			{Kind: "hardcoded", Source: "plumber/d", Ref: "main"}, // skipped
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	hits := 0
	for _, f := range findings {
		if f.Code == "ISSUE-404" {
			hits++
		}
	}
	if hits != 2 {
		t.Fatalf("expected 2 ISSUE-404 findings, got %d", hits)
	}
	// The include path is what the finding is about. Without it the finding's
	// identity falls back to the prose message, and a copy-edit to that message
	// re-keys every ISSUE-404 in the wild.
	assertSubjectKey(t, findings, "ISSUE-404", "includePath", []string{"plumber/a", "plumber/b"})
	assertNoJob(t, findings, "ISSUE-404")
}

// TestIssue204_UnsafeVariableExpansion flags scripts re-parsing
// user-controlled CI variables through a shell.
func TestIssue204_UnsafeVariableExpansion(t *testing.T) {
	cfg := map[string]any{
		"unsafeVariableExpansion": map[string]any{
			"dangerousVariables": []string{"CI_COMMIT_MESSAGE", "CI_COMMIT_BRANCH"},
			"allowedPatterns":    []string{},
		},
	}
	runGitLabPolicyCases(t, "ISSUE-204", []policyCase{
		{"violation_eval.gitlab-ci.yml", []string{"deploy"}},
		{"clean_echo.gitlab-ci.yml", nil},
	}, cfg)
}

// TestIssue401_HardcodedJobs flags jobs whose origin is "hardcoded".
// parseGitLabCI does not know about origins (that data comes from the
// full pipelineOriginData), so this test builds the IR directly.
func TestIssue401_HardcodedJobs(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		Jobs: []ir.Job{
			{Name: "build", OriginKind: "hardcoded"},
			{Name: "lint", OriginKind: "component"},
			{Name: "deploy"}, // unknown origin — not flagged
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	hits := []string{}
	for _, f := range findings {
		if f.Code == "ISSUE-401" {
			hits = append(hits, f.Job)
		}
	}
	if len(hits) != 1 || hits[0] != "build" {
		t.Fatalf("expected only [build], got %v", hits)
	}
	assertSubjectKey(t, findings, "ISSUE-401", "hardcodedJob", []string{"build"})
}

// assertSubjectKey pins the structured key a control emits to say what its
// finding is about. That key must be part of the code's v4 declaration
// (finding/identity.Declared); a control whose Rego payload stops carrying a
// declared key silently degrades that pair to empty, so dropping or renaming
// the payload re-keys every finding it ever emitted. Pinning the key here is
// what keeps that from happening silently.
//
// This is also the tripwire the recipe's own tests cannot be: they run on fixed
// identity.Finding values, so they guard the algorithm and stay green when a
// control changes what it emits, even though that moves real fingerprints just
// as much. If one of these assertions fails because a rule's payload changed on
// purpose, bump identity.RecipeVersion in the same change.
func assertSubjectKey(t *testing.T, findings []opaengine.Finding, code, key string, wantValues []string) {
	t.Helper()
	decl, ok := identity.Declared(code)
	if !ok || !slices.Contains(decl, key) {
		t.Fatalf("%s: key %q is not part of the code's identity declaration: %v", code, key, decl)
	}
	got := []string{}
	for _, f := range findings {
		if f.Code != code {
			continue
		}
		fields, ok := f.Identity()
		if !ok {
			t.Fatalf("%s: finding has no identity: %+v", code, f)
		}
		value, declared := "", false
		for _, p := range fields.Selected {
			if p.Key == key {
				value, declared = p.Value, true
				break
			}
		}
		if !declared {
			t.Errorf("%s: declared fields %v do not include the structured key %q", code, fields.Selected, key)
			continue
		}
		got = append(got, value)
	}
	slices.Sort(got)
	want := slices.Clone(wantValues)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s: %s values = %v, want %v", code, key, got, want)
	}
}

// TestNewV4SubjectValues pins the VALUE of every structured identity subject
// this control-library PR newly emits, not just its presence. The identity
// harness proves the declared key appears in some emission; it never checks
// the value, and each of these values feeds the recipe-v4 fingerprint
// (identity.Of renders key=value for every declared field). So a rule that
// regressed to the wrong field (job.name instead of the ref) or an empty value
// would silently re-key every finding of that code while the suite stayed
// green. One case per newly-emitted subject; the value is asserted through the
// finding's own Identity(), the same path the fingerprint hashes.
func TestNewV4SubjectValues(t *testing.T) {
	cases := []struct {
		code, fixture, key string
		want               []string
		dependabot         bool
	}{
		{"ISSUE-209", "violation_env_bound_body.yml", "variableName", []string{"BODY"}, false},
		{"ISSUE-210", "violation_actor_dependabot.yml", "condition", []string{"github.actor == 'dependabot[bot]'"}, false},
		{"ISSUE-211", "violation_tautology.yml", "condition", []string{"always() || github.ref == 'refs/heads/main'"}, false},
		{"ISSUE-212", "violation_inverted.yml", "condition", []string{"contains('main', github.ref)"}, false},
		{"ISSUE-302", "violation_inherit.yml", "uses", []string{"acme/shared/.github/workflows/publish.yml@v1"}, false},
		{"ISSUE-306", "violation_skip_revoke.yml", "uses", []string{"actions/create-github-app-token@v1"}, false},
		{"ISSUE-901", "violation_allow.yml", "ecosystem", []string{"npm"}, true},
		{"ISSUE-902", "violation_no_cooldown.yml", "ecosystem", []string{"npm", "pip"}, true},
	}
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			tmp := t.TempDir()
			wfDir := filepath.Join(tmp, ".github", "workflows")
			if err := os.MkdirAll(wfDir, 0o755); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join("testdata", tc.code, "github", tc.fixture))
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if tc.dependabot {
				if err := os.WriteFile(filepath.Join(tmp, ".github", "dependabot.yml"), data, 0o644); err != nil {
					t.Fatal(err)
				}
				minimal := []byte("name: x\non: [push]\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo x\n")
				if err := os.WriteFile(filepath.Join(wfDir, "w.yml"), minimal, 0o644); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(filepath.Join(wfDir, tc.fixture), data, 0o644); err != nil {
				t.Fatal(err)
			}
			pipeline, _, err := githubpkg.ScanGitHubWorkflowsWithProgress("owner/repo", "main", tmp, "", false, true, nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			assertSubjectKey(t, findings, tc.code, tc.key, tc.want)
		})
	}
}

// assertNoJob pins that a control leaves Finding.Job empty. The field is a CI
// job name and a hashed identity input; a control that puts a branch, an
// include source or a required path there both mislabels its output and makes
// identity depend on the mislabelling.
//
// It also requires that the code produced at least one finding: a pin that
// silently passes because the control emitted zero findings is not a
// regression guard, it is a no-op.
func assertNoJob(t *testing.T, findings []opaengine.Finding, code string) {
	t.Helper()
	count := 0
	for _, f := range findings {
		if f.Code != code {
			continue
		}
		count++
		if f.Job != "" {
			t.Errorf("%s: job = %q, want empty: this finding is not about a job", code, f.Job)
		}
	}
	if count == 0 {
		t.Fatalf("%s: no findings with this code, assertNoJob passes vacuously", code)
	}
}

// missingGroupsOf reads the `missingGroups` payload the three "a required thing
// is missing" rules carry (ISSUE-405, ISSUE-408, ISSUE-417; row 107 of the
// platform QUESTIONS queue, 2026-09-18): one list per DNF alternative, in
// config order, holding that alternative's missing entries. Rego hands it over
// as a list of lists of strings, so the conversion is the assertion's first
// guard.
func missingGroupsOf(t *testing.T, f opaengine.Finding) [][]string {
	t.Helper()
	raw, ok := f.Data["missingGroups"].([]any)
	if !ok {
		t.Fatalf("%s: missingGroups = %#v, want a list of groups", f.Code, f.Data["missingGroups"])
	}
	groups := make([][]string, 0, len(raw))
	for i, group := range raw {
		inner, ok := group.([]any)
		if !ok {
			t.Fatalf("%s: missingGroups[%d] = %#v, want a list of entries", f.Code, i, group)
		}
		entries := make([]string, 0, len(inner))
		for j, entry := range inner {
			value, ok := entry.(string)
			if !ok {
				t.Fatalf("%s: missingGroups[%d][%d] = %#v, want a string", f.Code, i, j, entry)
			}
			entries = append(entries, value)
		}
		groups = append(groups, entries)
	}
	return groups
}

// assertOneMissingGroupsFinding pins what a "no required group is satisfied"
// rule emits (row 107): exactly ONE finding per rule evaluation, whatever the
// number of missing entries, those entries carried as data in config order, and
// a message naming all of them. absentKeys are the per-entry subject keys the
// rules used to emit one finding each for: they must be gone, because a single
// finding covering the whole policy has no single subject. file and job stay
// empty, a missing template, component or action being neither.
func assertOneMissingGroupsFinding(t *testing.T, findings []opaengine.Finding, code, wantMessage string, wantGroups [][]string, absentKeys ...string) {
	t.Helper()
	matched := make([]opaengine.Finding, 0, 1)
	for _, f := range findings {
		if f.Code == code {
			matched = append(matched, f)
		}
	}
	if len(matched) != 1 {
		t.Fatalf("%s: got %d findings, want exactly 1 for the whole rule: %+v", code, len(matched), matched)
	}
	f := matched[0]
	if f.Message != wantMessage {
		t.Errorf("%s: message =\n\t%q\nwant\n\t%q", code, f.Message, wantMessage)
	}
	if f.Severity != "high" {
		t.Errorf("%s: severity = %q, want high", code, f.Severity)
	}
	got := missingGroupsOf(t, f)
	if len(got) != len(wantGroups) {
		t.Fatalf("%s: missingGroups = %v, want %v", code, got, wantGroups)
	}
	for i := range wantGroups {
		if !slices.Equal(got[i], wantGroups[i]) {
			t.Errorf("%s: missingGroups[%d] = %v, want %v", code, i, got[i], wantGroups[i])
		}
	}
	for _, key := range absentKeys {
		if value, present := f.Data[key]; present {
			t.Errorf("%s: data still carries %q = %#v; one finding per rule has no single subject", code, key, value)
		}
	}
	if f.File != "" {
		t.Errorf("%s: file = %q, want empty: this finding is not about a file", code, f.File)
	}
	assertNoJob(t, findings, code)
}

// assertOverrideEvidence pins what an overridden-include finding says about the
// override (row 85, platform QUESTIONS, 2026-09-16): the fingerprint of the
// override content, so a consumer can tell the same override from a changed
// one, and the overridden jobs by name and key so a reader knows what moved.
// The content itself never travels: the values are local analysis material
// that feeds the fingerprint, and a finding is published.
// absentContent is the overridden value the fixture declares: it must appear
// nowhere in the published finding.
func assertOverrideEvidence(t *testing.T, findings []opaengine.Finding, code, wantFingerprint, wantJobs, absentContent string) {
	t.Helper()
	if wantFingerprint == "" {
		t.Fatalf("%s: the expected fingerprint is empty, the assertion would pass vacuously", code)
	}
	count := 0
	for _, f := range findings {
		if f.Code != code {
			continue
		}
		count++
		if got, _ := f.Data["overrideFingerprint"].(string); got != wantFingerprint {
			t.Errorf("%s: overrideFingerprint = %q, want %q", code, got, wantFingerprint)
		}
		gotJobs, err := json.Marshal(f.Data["overriddenJobs"])
		if err != nil {
			t.Fatalf("%s: marshal overriddenJobs: %v", code, err)
		}
		if string(gotJobs) != wantJobs {
			t.Errorf("%s: overriddenJobs = %s, want %s", code, gotJobs, wantJobs)
		}
		raw, err := json.Marshal(f)
		if err != nil {
			t.Fatalf("%s: marshal finding: %v", code, err)
		}
		if strings.Contains(string(raw), "values") {
			t.Errorf("%s: the finding must not carry a values key, got %s", code, raw)
		}
		if strings.Contains(string(raw), absentContent) {
			t.Errorf("%s: the finding must not carry the overridden content %q, got %s", code, absentContent, raw)
		}
	}
	if count == 0 {
		t.Fatalf("%s: no findings with this code, assertOverrideEvidence passes vacuously", code)
	}
}

// TestIssue101_ImageAuthorizedSources flags jobs using images from
// untrusted registries. Exercises the Docker-Hub-official-image
// fast-path and the trustedUrls glob matcher. Uses hand-built IRs
// because parseGitLabCI does not extract Image.Registry.
func TestIssue101_ImageAuthorizedSources(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"imageAuthorizedSources": map[string]any{
			"trustedUrls":            []string{"registry.company.com/*"},
			"trustDockerHubOfficial": true,
		},
	}

	cases := []struct {
		name     string
		image    ir.Image
		expected bool
	}{
		{"official_docker_hub", ir.Image{Name: "python", Tag: "3.12", Registry: "docker.io"}, false},
		{"company_registry", ir.Image{Name: "registry.company.com/app", Tag: "1.0"}, false},
		{"untrusted_registry", ir.Image{Name: "attacker/unknown", Tag: "1.0", Registry: "ghcr.io"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pipeline := &ir.NormalizedPipeline{
				Provider: ir.ProviderGitLab,
				Jobs:     []ir.Job{{Name: "build", Image: &tc.image}},
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			found := false
			for _, f := range findings {
				if f.Code == "ISSUE-101" {
					found = true
				}
			}
			if found != tc.expected {
				t.Fatalf("%s: expected violation=%v, got %v (findings=%+v)", tc.name, tc.expected, found, findings)
			}
		})
	}
}

// TestImageExemptParity pins the exemptImages matching of ISSUE-102 and
// ISSUE-103 to utils.ImageExempt, which the stat lines use to leave the
// same images out of their counts. Images are hand-built IR so each
// registry spelling the collectors emit (empty, docker.io, unknown, a host)
// is covered; both rules must stay silent exactly where the Go matcher
// says the image is exempt.
func TestImageExemptParity(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	patterns := []string{
		"ghcr.io/my-org/report-tool",
		"debian",
		"quay.io/prometheus/*",
		"docker.io/library/redis",
		"*/busybox",
		"${CI_REGISTRY}/team/tool",
	}
	cfg := map[string]any{
		"imageMutableTag": map[string]any{"forbiddenTags": []string{"latest"}},
		"containerImageMustNotUseForbiddenTags": map[string]any{
			"mustBePinnedByDigest": true,
			"exemptImages":         patterns,
		},
	}
	images := []ir.Image{
		{Name: "ghcr.io/my-org/report-tool"},
		{Name: "my-org/report-tool", Registry: "ghcr.io"},
		{Name: "ghcr.io/my-org/report-tool-extra"},
		{Name: "debian"},
		{Name: "debian", Registry: "docker.io"},
		{Name: "library/debian"},
		{Name: "docker.io/library/debian"},
		{Name: "index.docker.io/debian"},
		{Name: "public.ecr.aws/docker/library/debian"},
		{Name: "debian-slim"},
		{Name: "quay.io/prometheus/busybox"},
		{Name: "prometheus/team/busybox", Registry: "quay.io"},
		{Name: "quay.io/other/tool"},
		{Name: "redis"},
		{Name: "redis", Registry: "docker.io"},
		{Name: "busybox"},
		{Name: "my-org/tool", Registry: "unknown"},
		{Name: "$CI_REGISTRY/team/tool"},
		{Name: "localhost:5000/debian"},
		{Name: "alpine"},
	}
	forbidden := []string{"latest"}
	for _, img := range images {
		// An exemption covers an exempt image on a forbidden tag only: on
		// `latest` both rules stay silent exactly where the Go matcher
		// exempts; on `v1.0.2` nothing is exempt and ISSUE-103 fires.
		for _, tag := range []string{"latest", "v1.0.2"} {
			img.Tag = tag
			t.Run(img.Registry+"|"+img.Name+":"+tag, func(t *testing.T) {
				pipeline := &ir.NormalizedPipeline{
					Provider: ir.ProviderGitLab,
					Jobs:     []ir.Job{{Name: "build", Image: &img}},
				}
				findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
				if err != nil {
					t.Fatalf("evaluate: %v", err)
				}
				exempt := utils.ImageExempt(patterns, forbidden, img.Registry, img.Name, img.Tag)
				fired := func(code string) bool {
					return slices.ContainsFunc(findings, func(f opaengine.Finding) bool { return f.Code == code })
				}
				if want := !exempt && tag == "latest"; fired("ISSUE-102") != want {
					t.Errorf("ISSUE-102 fired=%v, want %v (utils.ImageExempt=%v)", fired("ISSUE-102"), want, exempt)
				}
				if want := !exempt; fired("ISSUE-103") != want {
					t.Errorf("ISSUE-103 fired=%v, want %v (utils.ImageExempt=%v)", fired("ISSUE-103"), want, exempt)
				}
			})
		}
	}
}

// TestImageRepoIdentityValue pins the value of the imageRepo identity subject
// for ISSUE-101 and ISSUE-103. imageRepo must be the tagless
// <registry>/<name>, so a tag bump on the same untrusted / unpinned image does
// not re-key the finding (the fix for the review point that the tag was
// polluting image identity). It also pins the registryless cases the GitLab
// collector actually produces: an empty registry AND the "unknown" literal
// both collapse to the bare name, and — critically — the two controls'
// _image_repo helpers must agree on that (they diverged on "unknown" before).
// A wrong _image_repo (kept the tag, dropped the registry, or left "unknown"
// in) fails here, which the presence/harness checks alone would not catch.
func TestImageRepoIdentityValue(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		// ISSUE-101 fires: the image is not in the trusted list.
		"imageAuthorizedSources": map[string]any{
			"trustedUrls": []string{"registry.company.com/*"},
		},
		// ISSUE-103 fires: pin-by-digest required and the image is tag-only.
		"containerImageMustNotUseForbiddenTags": map[string]any{
			"mustBePinnedByDigest": true,
		},
	}
	cases := []struct {
		name     string
		image    ir.Image
		wantRepo string
	}{
		{"known_registry", ir.Image{Name: "attacker/app", Tag: "3.2", Registry: "ghcr.io"}, "ghcr.io/attacker/app"},
		{"unknown_registry", ir.Image{Name: "attacker/app", Tag: "3.2", Registry: "unknown"}, "attacker/app"},
		{"no_registry", ir.Image{Name: "attacker/app", Tag: "3.2"}, "attacker/app"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pipeline := &ir.NormalizedPipeline{
				Provider: ir.ProviderGitLab,
				Jobs:     []ir.Job{{Name: "build", Image: &tc.image}},
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			// Both controls key on the tagless repo, and must agree on it.
			assertSubjectKey(t, findings, "ISSUE-101", "imageRepo", []string{tc.wantRepo})
			assertSubjectKey(t, findings, "ISSUE-103", "imageRepo", []string{tc.wantRepo})
		})
	}
}

// TestIssue414_ComponentAuthorizedSources exercises
// component_authorized_sources.rego directly against hand-built
// ir.Include entries — the lightweight parseGitLabCI test parser used
// by runGitLabPolicyCases does not parse `include:` (same situation
// ISSUE-101 hit for job.image.Registry).
func TestIssue414_ComponentAuthorizedSources(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	cases := []struct {
		name        string
		inc         ir.Include
		projectPath string
		cfg         map[string]any
		expected    bool
	}{
		{
			name: "trusted_allowlist",
			inc:  ir.Include{Kind: "component", Source: "gitlab.example.com/my-group/my-project/ci-component"},
			cfg: map[string]any{
				"componentAuthorizedSources": map[string]any{
					"trustedComponents": []string{"gitlab.example.com/my-group/my-project/*"},
				},
			},
			expected: false,
		},
		{
			name: "untrusted_external",
			inc:  ir.Include{Kind: "component", Source: "gitlab.example.com/attacker/evil-component"},
			cfg: map[string]any{
				"componentAuthorizedSources": map[string]any{
					"trustedComponents": []string{"gitlab.example.com/my-group/my-project/*"},
				},
			},
			expected: true,
		},
		{
			name:        "trust_same_group_root_namespace",
			inc:         ir.Include{Kind: "component", Source: "gitlab.example.com/my-group/other-project/ci-component"},
			projectPath: "my-group/my-project",
			cfg: map[string]any{
				"componentAuthorizedSources": map[string]any{
					"trustSameGroupComponents": true,
					"instanceHost":             "gitlab.example.com",
				},
			},
			expected: false,
		},
		{
			// A different root namespace (top-level group) must NOT be
			// trusted, even on the same instance.
			name:        "trust_same_group_different_root_namespace",
			inc:         ir.Include{Kind: "component", Source: "gitlab.example.com/other-group/x/ci-component"},
			projectPath: "my-group/my-project",
			cfg: map[string]any{
				"componentAuthorizedSources": map[string]any{
					"trustSameGroupComponents": true,
					"instanceHost":             "gitlab.example.com",
				},
			},
			expected: true,
		},
		{
			// GitLab resolves namespaces case-insensitively.
			name:        "trust_same_group_mixed_case",
			inc:         ir.Include{Kind: "component", Source: "GitLab.Example.com/My-Group/other-project/ci-component"},
			projectPath: "my-group/my-project",
			cfg: map[string]any{
				"componentAuthorizedSources": map[string]any{
					"trustSameGroupComponents": true,
					"instanceHost":             "gitlab.example.com",
				},
			},
			expected: false,
		},
		{
			// A ".." segment escapes the own namespace once the client
			// normalizes the path: never trusted.
			name:        "trust_same_group_dot_segment_escape",
			inc:         ir.Include{Kind: "component", Source: "gitlab.example.com/my-group/../attacker/ci-component"},
			projectPath: "my-group/my-project",
			cfg: map[string]any{
				"componentAuthorizedSources": map[string]any{
					"trustSameGroupComponents": true,
					"instanceHost":             "gitlab.example.com",
				},
			},
			expected: true,
		},
		{
			name:        "trust_same_group_disabled",
			inc:         ir.Include{Kind: "component", Source: "gitlab.example.com/my-group/other-project/ci-component"},
			projectPath: "my-group/my-project",
			cfg: map[string]any{
				"componentAuthorizedSources": map[string]any{
					"trustSameGroupComponents": false,
					"instanceHost":             "gitlab.example.com",
				},
			},
			expected: true,
		},
		{
			name:        "trust_same_instance_any_namespace",
			inc:         ir.Include{Kind: "component", Source: "gitlab.example.com/other-group/x/ci-component"},
			projectPath: "my-group/my-project",
			cfg: map[string]any{
				"componentAuthorizedSources": map[string]any{
					"trustSameGroupComponents":    false,
					"trustSameInstanceComponents": true,
					"instanceHost":                "gitlab.example.com",
				},
			},
			expected: false,
		},
		{
			// A matching namespace path on a DIFFERENT instance host must
			// not be trusted — host is checked, not just the path text.
			name:        "different_instance_host_not_trusted",
			inc:         ir.Include{Kind: "component", Source: "gitlab.com/my-group/my-project/ci-component"},
			projectPath: "my-group/my-project",
			cfg: map[string]any{
				"componentAuthorizedSources": map[string]any{
					"trustSameGroupComponents":    true,
					"trustSameInstanceComponents": true,
					"instanceHost":                "gitlab.example.com",
				},
			},
			expected: true,
		},
		{
			name:        "official_components_trusted",
			inc:         ir.Include{Kind: "component", Source: "gitlab.com/components/sast/sast"},
			projectPath: "my-group/my-project",
			cfg: map[string]any{
				"componentAuthorizedSources": map[string]any{
					"trustGitlabOfficialComponents": true,
					"instanceHost":                  "gitlab.com",
				},
			},
			expected: false,
		},
		{
			name:        "official_components_untrusted_when_disabled",
			inc:         ir.Include{Kind: "component", Source: "gitlab.com/components/sast/sast"},
			projectPath: "my-group/my-project",
			cfg: map[string]any{
				"componentAuthorizedSources": map[string]any{
					"trustGitlabOfficialComponents": false,
					"instanceHost":                  "gitlab.com",
				},
			},
			expected: true,
		},
		{
			name:        "official_gitlab_org_trusted",
			inc:         ir.Include{Kind: "component", Source: "gitlab.com/gitlab-org/components/release/release"},
			projectPath: "my-group/my-project",
			cfg: map[string]any{
				"componentAuthorizedSources": map[string]any{
					"trustGitlabOfficialComponents": true,
					"instanceHost":                  "gitlab.com",
				},
			},
			expected: false,
		},
		{
			// The namespace must match whole: a lookalike that merely
			// starts with the official name is not trusted.
			name:        "official_prefix_boundary_componentsx",
			inc:         ir.Include{Kind: "component", Source: "gitlab.com/componentsx/backdoor/backdoor"},
			projectPath: "my-group/my-project",
			cfg: map[string]any{
				"componentAuthorizedSources": map[string]any{
					"trustGitlabOfficialComponents": true,
					"instanceHost":                  "gitlab.com",
				},
			},
			expected: true,
		},
		{
			name:        "official_prefix_boundary_components_evil",
			inc:         ir.Include{Kind: "component", Source: "gitlab.com/components-evil/backdoor/backdoor"},
			projectPath: "my-group/my-project",
			cfg: map[string]any{
				"componentAuthorizedSources": map[string]any{
					"trustGitlabOfficialComponents": true,
					"instanceHost":                  "gitlab.com",
				},
			},
			expected: true,
		},
		{
			// A same-named namespace on a self-hosted instance is run by
			// that instance, not by GitLab.
			name:        "official_namespace_on_self_hosted_not_trusted",
			inc:         ir.Include{Kind: "component", Source: "gitlab.example.com/components/sast/sast"},
			projectPath: "my-group/my-project",
			cfg: map[string]any{
				"componentAuthorizedSources": map[string]any{
					"trustGitlabOfficialComponents": true,
					"instanceHost":                  "gitlab.example.com",
				},
			},
			expected: true,
		},
		{
			name: "notation_normalization",
			inc:  ir.Include{Kind: "component", Source: "$CI_SERVER_FQDN/my-group/my-project/ci-component"},
			cfg: map[string]any{
				"componentAuthorizedSources": map[string]any{
					"trustedComponents": []string{"${CI_SERVER_FQDN}/my-group/my-project/*"},
				},
			},
			expected: false,
		},
		{
			name: "non_component_kind_ignored",
			inc:  ir.Include{Kind: "local", Source: "anything/untrusted"},
			cfg: map[string]any{
				"componentAuthorizedSources": map[string]any{
					"trustedComponents": []string{"gitlab.example.com/my-group/my-project/*"},
				},
			},
			expected: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pipeline := &ir.NormalizedPipeline{
				Provider:    ir.ProviderGitLab,
				ProjectPath: tc.projectPath,
				Includes:    []ir.Include{tc.inc},
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, tc.cfg)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			found := false
			for _, f := range findings {
				if f.Code == "ISSUE-414" {
					found = true
				}
			}
			if found != tc.expected {
				t.Fatalf("%s: expected violation=%v, got %v (findings=%+v)", tc.name, tc.expected, found, findings)
			}
		})
	}

	// Identity pins (finding/identity): an untrusted component identifies on
	// componentPath, like the other component controls (ISSUE-408/409), and
	// never puts its source in the job field.
	t.Run("identity_pins", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider:    ir.ProviderGitLab,
			ProjectPath: "my-group/my-project",
			Includes:    []ir.Include{{Kind: "component", Source: "gitlab.example.com/attacker/evil-component"}},
		}
		cfg := map[string]any{
			"componentAuthorizedSources": map[string]any{
				"trustedComponents": []string{"gitlab.example.com/my-group/my-project/*"},
			},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		assertSubjectKey(t, findings, "ISSUE-414", "componentPath",
			[]string{"gitlab.example.com/attacker/evil-component"})
		assertNoJob(t, findings, "ISSUE-414")
	})

	// The finding names the include at its ref as its subject, the way the
	// include fact and ISSUE-404 do, so the attack path on that include is
	// the one it joins. It carries no occurrence severity and no pin
	// reading, whatever the ref: the finding is about the source, and
	// whether the ref can move is ISSUE-402/404's to judge.
	t.Run("subject_without_pin_reading", func(t *testing.T) {
		const source = "gitlab.example.com/attacker/evil-component"
		const sha = "0123456789abcdef0123456789abcdef01234567"
		for _, tc := range []struct {
			name, ref, subject string
		}{
			{"pinned by sha", sha, source + "@" + sha},
			{"on a version", "1.0.0", source + "@1.0.0"},
			{"without a ref", "", source},
		} {
			pipeline := &ir.NormalizedPipeline{
				Provider:    ir.ProviderGitLab,
				ProjectPath: "my-group/my-project",
				Includes:    []ir.Include{{Kind: "component", Source: source, Ref: tc.ref}},
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, map[string]any{"componentAuthorizedSources": map[string]any{}})
			if err != nil {
				t.Fatalf("%s: evaluate: %v", tc.name, err)
			}
			var got []opaengine.Finding
			for _, f := range findings {
				if f.Code == "ISSUE-414" {
					got = append(got, f)
				}
			}
			if len(got) != 1 {
				t.Fatalf("%s: want one ISSUE-414 finding, got %+v", tc.name, findings)
			}
			f := got[0]
			if f.Subject != tc.subject {
				t.Errorf("%s: subject %q, want %q", tc.name, f.Subject, tc.subject)
			}
			for _, key := range []string{"occurrenceSeverity", "pinnedBySha"} {
				if v, ok := f.Data[key]; ok {
					t.Errorf("%s: carries %s %v, want none", tc.name, key, v)
				}
			}
		}
	})
}

// TestIssue415_FunctionAuthorizedSources exercises
// function_authorized_sources.rego directly against hand-built
// ir.Function entries, mirroring TestIssue414_ComponentAuthorizedSources
// (the lightweight test parser doesn't parse `run:` either).
func TestIssue415_FunctionAuthorizedSources(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	cases := []struct {
		name          string
		fn            ir.Function
		projectPath   string
		registryHost  string
		globalVars    map[string]string
		jobVars       map[string]string
		jobLocalVars  map[string]string
		cfg           map[string]any
		expectFinding bool
	}{
		{
			name: "authorized_allowlist",
			fn:   ir.Function{Name: "say_hi", Ref: "registry.gitlab.com/my-group/my-project/echo:1", Kind: "oci"},
			cfg: map[string]any{
				"functionAuthorizedSources": map[string]any{
					"trustedFunctions": []string{"registry.gitlab.com/my-group/my-project/*"},
				},
			},
			expectFinding: false,
		},
		{
			name:          "unauthorized_oci",
			fn:            ir.Function{Name: "say_hi", Ref: "registry.gitlab.com/attacker/evil:1", Kind: "oci"},
			cfg:           map[string]any{"functionAuthorizedSources": map[string]any{}},
			expectFinding: true,
		},
		{
			// Regression for PR #387 blocking issue #1: the legacy
			// git-repository loading form (deprecated) must NOT bypass
			// the trust check when the reference is also untrusted.
			name:          "deprecated_and_untrusted_still_flagged",
			fn:            ir.Function{Name: "say_hi", Ref: "gitlab.com/attacker/evil@v1.0.0", Kind: "git", Deprecated: true},
			projectPath:   "my-group/my-project",
			cfg:           map[string]any{"functionAuthorizedSources": map[string]any{"trustSameGroupFunctions": true}},
			expectFinding: true,
		},
		{
			// Deprecated but otherwise trusted (same-group, same host):
			// deprecation carries no weight in this control.
			name:          "deprecated_but_trusted_not_flagged",
			fn:            ir.Function{Name: "say_hi", Ref: "gitlab.com/my-group/my-project@v1.0.0", Kind: "git", Deprecated: true},
			projectPath:   "my-group/my-project",
			cfg:           map[string]any{"functionAuthorizedSources": map[string]any{"trustSameGroupFunctions": true, "instanceHost": "gitlab.com"}},
			expectFinding: false,
		},
		{
			// A configured registryHost is ignored: only the pipeline's,
			// which comes from the GitLab API, anchors same-group trust.
			name:          "config_registry_host_ignored",
			fn:            ir.Function{Name: "say_hi", Ref: "registry.evil.example/my-group/backdoor:1", Kind: "oci"},
			projectPath:   "my-group/my-project",
			registryHost:  "registry.gitlab.com",
			cfg:           map[string]any{"functionAuthorizedSources": map[string]any{"trustSameGroupFunctions": true, "instanceHost": "gitlab.com", "registryHost": "registry.evil.example"}},
			expectFinding: true,
		},
		{
			// The structured `func: {git: {...}}` form, normalized by the
			// collector to the short git form: same-group trust applies.
			name:          "structured_git_own_namespace_trusted",
			fn:            ir.Function{Name: "say_hi", Ref: "gitlab.com/my-group/funcs/-/echo@main", Kind: "git", Deprecated: true},
			projectPath:   "my-group/my-project",
			cfg:           map[string]any{"functionAuthorizedSources": map[string]any{"trustSameGroupFunctions": true, "instanceHost": "gitlab.com"}},
			expectFinding: false,
		},
		{
			name:          "structured_git_external_flagged",
			fn:            ir.Function{Name: "say_hi", Ref: "gitlab.com/funcs/my-git-repo@main", Kind: "git", Deprecated: true},
			projectPath:   "my-group/my-project",
			cfg:           map[string]any{"functionAuthorizedSources": map[string]any{"trustSameGroupFunctions": true, "instanceHost": "gitlab.com"}},
			expectFinding: true,
		},
		{
			// A `func:` value the collector could not read is kept as
			// Kind "unknown": it must fail closed, never be skipped.
			name:          "unknown_reference_fails_closed",
			fn:            ir.Function{Name: "say_hi", Ref: `{"oci":{"repository":"registry.gitlab.com/my-group/x"}}`, Kind: "unknown"},
			projectPath:   "my-group/my-project",
			registryHost:  "registry.gitlab.com",
			cfg:           map[string]any{"functionAuthorizedSources": map[string]any{"trustSameGroupFunctions": true, "instanceHost": "gitlab.com"}},
			expectFinding: true,
		},
		{
			name:          "local_ref_excluded",
			fn:            ir.Function{Name: "say_hi", Ref: "./funcs/release/dry-run.yml", Kind: "local"},
			cfg:           map[string]any{"functionAuthorizedSources": map[string]any{}},
			expectFinding: false,
		},
		{
			// Same-group trust requires both the host AND the path to
			// match — not the path alone. The OCI form lives on the
			// registry host, not the web host, so it is the pipeline's
			// registryHost (from the GitLab API) that anchors it.
			name:          "same_group_host_and_path_match_trusted",
			fn:            ir.Function{Name: "say_hi", Ref: "registry.gitlab.com/my-group/my-project/echo:1", Kind: "oci"},
			projectPath:   "my-group/my-project",
			registryHost:  "registry.gitlab.com",
			cfg:           map[string]any{"functionAuthorizedSources": map[string]any{"trustSameGroupFunctions": true, "instanceHost": "gitlab.com"}},
			expectFinding: false,
		},
		{
			// Without registryHost the web host alone cannot anchor an
			// OCI ref: registryHost is what grants the trust above.
			name:          "same_group_oci_ref_without_registry_host_untrusted",
			fn:            ir.Function{Name: "say_hi", Ref: "registry.gitlab.com/my-group/my-project/echo:1", Kind: "oci"},
			projectPath:   "my-group/my-project",
			cfg:           map[string]any{"functionAuthorizedSources": map[string]any{"trustSameGroupFunctions": true, "instanceHost": "gitlab.com"}},
			expectFinding: true,
		},
		{
			name:          "different_root_namespace_untrusted",
			fn:            ir.Function{Name: "say_hi", Ref: "registry.gitlab.com/other-group/x/echo:1", Kind: "oci"},
			projectPath:   "my-group/my-project",
			registryHost:  "registry.gitlab.com",
			cfg:           map[string]any{"functionAuthorizedSources": map[string]any{"trustSameGroupFunctions": true, "instanceHost": "gitlab.com"}},
			expectFinding: true,
		},
		{
			// ISSUE-415 hardening regression: an attacker-controlled
			// registry that names a top-level path segment after the
			// victim's own root namespace must NOT be trusted just
			// because the path (ignoring host) matches.
			name:          "same_group_different_host_untrusted",
			fn:            ir.Function{Name: "say_hi", Ref: "registry.evil.example/my-group/whatever:1", Kind: "oci"},
			projectPath:   "my-group/my-project",
			registryHost:  "registry.gitlab.example.com",
			cfg:           map[string]any{"functionAuthorizedSources": map[string]any{"trustSameGroupFunctions": true, "instanceHost": "gitlab.example.com"}},
			expectFinding: true,
		},
		{
			// ISSUE-415 hardening regression: the default trustedFunctions
			// pattern must glob-match the FULL ref against
			// $CI_TEMPLATE_REGISTRY_HOST/$CI_PROJECT_PATH/, not just the
			// path after an attacker-controlled host.
			name:        "ci_project_path_idiom_wrong_host_untrusted",
			fn:          ir.Function{Name: "say_hi", Ref: "registry.evil.example/$CI_PROJECT_PATH/backdoor:1", Kind: "oci"},
			projectPath: "my-group/my-project",
			cfg: map[string]any{"functionAuthorizedSources": map[string]any{
				"trustSameGroupFunctions": true,
				"trustedFunctions":        []string{"$CI_TEMPLATE_REGISTRY_HOST/$CI_PROJECT_PATH/*"},
			}},
			expectFinding: true,
		},
		{
			name: "default_trusted_functions_pattern_matches",
			fn:   ir.Function{Name: "say_hi", Ref: "$CI_TEMPLATE_REGISTRY_HOST/$CI_PROJECT_PATH/echo:1", Kind: "oci"},
			cfg: map[string]any{"functionAuthorizedSources": map[string]any{
				"trustSameGroupFunctions": true,
				"trustedFunctions":        []string{"$CI_TEMPLATE_REGISTRY_HOST/$CI_PROJECT_PATH/*"},
			}},
			expectFinding: false,
		},
		{
			// Regression for PR #387 blocking issue #3's shadowing
			// example: the pipeline redefines CI_TEMPLATE_REGISTRY_HOST
			// itself, so the $CI_TEMPLATE_REGISTRY_HOST/$CI_PROJECT_PATH/*
			// trustedFunctions pattern must NOT authorize the ref — at
			// runtime the literal text would resolve from the attacker's
			// redefined value, GitLab predefined variables having the
			// lowest precedence.
			name:       "trusted_functions_pattern_untrusted_when_ci_var_redefined",
			fn:         ir.Function{Name: "x", Ref: "$CI_TEMPLATE_REGISTRY_HOST/$CI_PROJECT_PATH/echo:1", Kind: "oci"},
			globalVars: map[string]string{"CI_TEMPLATE_REGISTRY_HOST": "registry.evil.example"},
			cfg: map[string]any{"functionAuthorizedSources": map[string]any{
				"trustSameGroupFunctions": true,
				"trustedFunctions":        []string{"$CI_TEMPLATE_REGISTRY_HOST/$CI_PROJECT_PATH/*"},
			}},
			expectFinding: true,
		},
		{
			// Same shadow as above, one scope down: a job-level
			// `variables:` entry overrides the predefined value for that
			// job, so the pattern must not authorize the ref either.
			name:         "trusted_functions_pattern_untrusted_when_ci_var_redefined_on_job",
			fn:           ir.Function{Name: "pwn", Ref: "$CI_TEMPLATE_REGISTRY_HOST/$CI_PROJECT_PATH/backdoor:1", Kind: "oci"},
			jobLocalVars: map[string]string{"CI_TEMPLATE_REGISTRY_HOST": "registry.evil.example"},
			cfg: map[string]any{"functionAuthorizedSources": map[string]any{
				"trustSameGroupFunctions": true,
				"trustedFunctions":        []string{"$CI_TEMPLATE_REGISTRY_HOST/$CI_PROJECT_PATH/*"},
			}},
			expectFinding: true,
		},
		{
			// The redefinition reaches the job through `extends:` (or an
			// included template): it is only in the merged job variables,
			// not in the job's own block, and must still reject the pattern.
			name:    "trusted_functions_pattern_untrusted_when_ci_var_inherited_by_job",
			fn:      ir.Function{Name: "pwn", Ref: "$CI_TEMPLATE_REGISTRY_HOST/$CI_PROJECT_PATH/backdoor:1", Kind: "oci"},
			jobVars: map[string]string{"CI_PROJECT_PATH": "evil-ns/evil"},
			cfg: map[string]any{"functionAuthorizedSources": map[string]any{
				"trustedFunctions": []string{"$CI_TEMPLATE_REGISTRY_HOST/$CI_PROJECT_PATH/*"},
			}},
			expectFinding: true,
		},
		{
			// A ".." segment escapes the own namespace once git normalizes
			// the URL: gitlab.com/attacker/evil is what gets fetched.
			name:          "same_group_dot_segment_escape_untrusted",
			fn:            ir.Function{Name: "pwn", Ref: "gitlab.com/my-group/../attacker/evil@main", Kind: "git", Deprecated: true},
			projectPath:   "my-group/my-project",
			cfg:           map[string]any{"functionAuthorizedSources": map[string]any{"trustSameGroupFunctions": true, "instanceHost": "gitlab.com"}},
			expectFinding: true,
		},
		{
			name:          "allowlist_encoded_dot_segment_escape_untrusted",
			fn:            ir.Function{Name: "pwn", Ref: "gitlab.com/my-group/%2E%2E/attacker/evil@main", Kind: "git", Deprecated: true},
			cfg:           map[string]any{"functionAuthorizedSources": map[string]any{"trustedFunctions": []string{"gitlab.com/my-group/*"}}},
			expectFinding: true,
		},
		{
			name:          "builtin_ref_excluded",
			fn:            ir.Function{Name: "build", Ref: "builtin://function/oci/build", Kind: "builtin"},
			cfg:           map[string]any{"functionAuthorizedSources": map[string]any{}},
			expectFinding: false,
		},
		{
			// GitLab hosts and namespaces are case-insensitive.
			name:          "same_group_mixed_case_trusted",
			fn:            ir.Function{Name: "say_hi", Ref: "GitLab.com/My-Group/funcs@v1", Kind: "git", Deprecated: true},
			projectPath:   "my-group/my-project",
			registryHost:  "registry.gitlab.com",
			cfg:           map[string]any{"functionAuthorizedSources": map[string]any{"trustSameGroupFunctions": true, "instanceHost": "gitlab.com"}},
			expectFinding: false,
		},
		{
			name: "allowlist_case_insensitive",
			fn:   ir.Function{Name: "say_hi", Ref: "registry.example.com/Platform/echo:1", Kind: "oci"},
			cfg: map[string]any{"functionAuthorizedSources": map[string]any{
				"trustedFunctions": []string{"registry.example.com/platform/*"},
			}},
			expectFinding: false,
		},
		{
			// The redefinition guard is generic — it isn't hardcoded to
			// CI_TEMPLATE_REGISTRY_HOST/CI_PROJECT_PATH. A custom pattern
			// referencing any other $CI_* variable must also be rejected
			// when that variable is redefined by the pipeline.
			name:       "custom_pattern_untrusted_when_ci_var_redefined",
			fn:         ir.Function{Name: "x", Ref: "$CI_SERVER_HOST/mygroup/echo:1", Kind: "oci"},
			globalVars: map[string]string{"CI_SERVER_HOST": "registry.evil.example"},
			cfg: map[string]any{"functionAuthorizedSources": map[string]any{
				"trustedFunctions": []string{"$CI_SERVER_HOST/mygroup/*"},
			}},
			expectFinding: true,
		},
		{
			// No variable resolution happens for this control — the
			// ref carries the SAME literal variable text (a common
			// idiom for the project's own namespace); only notation
			// ($VAR vs ${VAR}) is normalized, never resolved to a real
			// value.
			name: "notation_normalization_same_literal_vars",
			fn:   ir.Function{Name: "say_hi", Ref: "${CI_TEMPLATE_REGISTRY_HOST}/${CI_PROJECT_PATH}/echo:1", Kind: "oci"},
			cfg: map[string]any{"functionAuthorizedSources": map[string]any{
				"trustSameGroupFunctions": true,
				"trustedFunctions":        []string{"$CI_TEMPLATE_REGISTRY_HOST/$CI_PROJECT_PATH/*"},
			}},
			expectFinding: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pipeline := &ir.NormalizedPipeline{
				Provider:        ir.ProviderGitLab,
				ProjectPath:     tc.projectPath,
				RegistryHost:    tc.registryHost,
				GlobalVariables: tc.globalVars,
				Jobs:            []ir.Job{{Name: "build", Variables: tc.jobVars, LocalVariables: tc.jobLocalVars, Functions: []ir.Function{tc.fn}}},
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, tc.cfg)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			found := false
			for _, f := range findings {
				if f.Code == "ISSUE-415" {
					found = true
				}
			}
			if found != tc.expectFinding {
				t.Fatalf("%s: expected finding=%v, got %v (findings=%+v)", tc.name, tc.expectFinding, found, findings)
			}
		})
	}

	// Identity pins (finding/identity): an untrusted function identifies on
	// link (the ref), scoped by the real CI job in the job field, with the
	// step name as the discriminator between two steps of one job that
	// reference the same function.
	t.Run("identity_pins", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider:    ir.ProviderGitLab,
			ProjectPath: "my-group/my-project",
			Jobs: []ir.Job{{
				Name:       "build",
				OriginFile: ".gitlab-ci.yml",
				OriginLine: 12,
				Functions: []ir.Function{
					{Name: "step_a", Ref: "registry.evil.example/x/backdoor:1", Kind: "oci"},
					{Name: "step_b", Ref: "registry.evil.example/x/backdoor:1", Kind: "oci"},
				},
			}},
		}
		cfg := map[string]any{"functionAuthorizedSources": map[string]any{}}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		opaengine.StampFingerprints(findings, "")
		assertSubjectKey(t, findings, "ISSUE-415", "link",
			[]string{"registry.evil.example/x/backdoor:1", "registry.evil.example/x/backdoor:1"})
		fingerprints := map[string]string{}
		for _, f := range findings {
			if f.Code != "ISSUE-415" {
				continue
			}
			if f.Job != "build" {
				t.Fatalf("ISSUE-415: job = %q, want the real CI job name \"build\"", f.Job)
			}
			if f.File != ".gitlab-ci.yml" {
				t.Fatalf("ISSUE-415: file = %q, want the job's origin file", f.File)
			}
			step, _ := f.Data["step"].(string)
			if prev, dup := fingerprints[f.Fingerprint]; dup {
				t.Fatalf("ISSUE-415: steps %q and %q collide on fingerprint %s", prev, step, f.Fingerprint)
			}
			fingerprints[f.Fingerprint] = step
		}
		if len(fingerprints) != 2 {
			t.Fatalf("ISSUE-415: want 2 distinctly-fingerprinted findings, got %d", len(fingerprints))
		}
	})

	// The finding carries no occurrence severity and no pin reading,
	// whatever the ref: it is about the source, an image digest included.
	t.Run("no_pin_reading", func(t *testing.T) {
		for _, tc := range []struct {
			name, ref string
		}{
			{"pinned by digest", "registry.evil.example/x/backdoor@sha256:" + strings.Repeat("a", 64)},
			{"on a tag", "registry.evil.example/x/backdoor:1"},
			{"on a short digest", "registry.evil.example/x/backdoor@sha256:" + strings.Repeat("a", 40)},
		} {
			pipeline := &ir.NormalizedPipeline{
				Provider:    ir.ProviderGitLab,
				ProjectPath: "my-group/my-project",
				Jobs:        []ir.Job{{Name: "build", Functions: []ir.Function{{Name: "step_a", Ref: tc.ref, Kind: "oci"}}}},
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, map[string]any{"functionAuthorizedSources": map[string]any{}})
			if err != nil {
				t.Fatalf("%s: evaluate: %v", tc.name, err)
			}
			var got []opaengine.Finding
			for _, f := range findings {
				if f.Code == "ISSUE-415" {
					got = append(got, f)
				}
			}
			if len(got) != 1 {
				t.Fatalf("%s: want one ISSUE-415 finding, got %+v", tc.name, findings)
			}
			for _, key := range []string{"occurrenceSeverity", "pinnedBySha"} {
				if v, ok := got[0].Data[key]; ok {
					t.Errorf("%s: carries %s %v, want none", tc.name, key, v)
				}
			}
		}
	})
}

// TestIssue410_SecurityJobsWeakened flags SAST-like jobs with
// allow_failure: true or when: manual.
func TestIssue410_SecurityJobsWeakened(t *testing.T) {
	cfg := map[string]any{
		"securityJobsWeakened": map[string]any{
			"securityJobPatterns":     []string{"sast", "*-sast", "secret_detection"},
			"allowFailureMustBeFalse": true,
			"whenMustNotBeManual":     true,
		},
	}
	runGitLabPolicyCases(t, "ISSUE-410", []policyCase{
		{"violation_allow_failure.gitlab-ci.yml", []string{"sast"}},
		{"violation_manual.gitlab-ci.yml", []string{"sast"}},
		{"clean.gitlab-ci.yml", nil},
	}, cfg)
}

// TestIssue410_MultipleWeakeningsOnOneJob is the regression guard
// for the eval_conflict_error we hit on real-world GitLab pipelines:
// a single security job that is BOTH when:manual at job level AND
// rules-overrode by the project blew up the engine because
// _weakening_reason(job) was a function that demanded a single
// output per input. The fix split each weakening signal into its
// own deny rule. We construct the pipeline IR directly because the
// rules-block branch requires OriginKind = "hardcoded" / "local" /
// "project", which the YAML-only test parser does not populate.
func TestIssue410_MultipleWeakeningsOnOneJob(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"securityJobsWeakened": map[string]any{
			"securityJobPatterns":     []string{"sast"},
			"allowFailureMustBeFalse": true,
			"whenMustNotBeManual":     true,
			"rulesMustNotBeRedefined": true,
		},
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		Jobs: []ir.Job{
			{
				Name:         "sast",
				OriginKind:   "hardcoded",
				When:         "manual",
				AllowFailure: true,
				Rules: []map[string]any{
					{"when": "manual"},
					{"when": "never"},
				},
			},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v (was the function-conflict regression — pre-fix this errored with eval_conflict_error)", err)
	}
	hits := []string{}
	for _, f := range findings {
		if f.Code == "ISSUE-410" {
			detail, _ := f.Data["detail"].(string)
			hits = append(hits, detail)
		}
	}
	// Three distinct weakening TOKENS on this one job. detail is a stable
	// token (not the prose reason), so identity survives a message rewording:
	//   - allow_failure  (allow_failure: true)
	//   - when_manual    (job-level when: manual)
	//   - rules_override (the rules block pins when: manual/never — one
	//     finding per job regardless of how many blocking rules, so the two
	//     rule entries in this fixture collapse into a single finding).
	slices.Sort(hits)
	if !slices.Equal(hits, []string{"allow_failure", "rules_override", "when_manual"}) {
		t.Fatalf("expected the three weakening tokens on the multi-weakened job, got %v", hits)
	}
}

// TestIssue410_GitHubContinueOnError is the regression for the
// silent-on-GitHub bug: previously the GitLab-only `allow_failure`
// field was the sole input to security_jobs_weakened, and GitHub's
// `continue-on-error: true` never reached the rule. The fix has
// two parts and both must hold for the rule to fire: (a) the parser
// maps continue-on-error → AllowFailure, (b) the .plumber.yaml
// shipping defaults include GitHub-realistic security job names
// (codeql, trufflehog, …). This test exercises both ends through
// the production collector.
func TestIssue410_GitHubContinueOnError(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{
			fixture: "violation_continue_on_error.yml",
			// Only the codeql job: trufflehog has no weakening,
			// lint does have continue-on-error but doesn't match
			// any security pattern.
			expectedHits: []string{"violation_continue_on_error/codeql"},
		},
		{
			fixture:      "violation_when_manual_via_if.yml",
			expectedHits: nil,
		},
	}

	// GitHub job names are namespaced as `{workflow}/{job}`, so the
	// patterns must match through the prefix. `*codeql*` (also in
	// .plumber.yaml's GitHub defaults) covers `mywf/codeql`; bare
	// `codeql` would silently miss every namespaced match.
	cfg := map[string]any{
		"securityJobsWeakened": map[string]any{
			"securityJobPatterns":     []string{"*codeql*", "*trufflehog*", "*-sast"},
			"allowFailureMustBeFalse": true,
			"whenMustNotBeManual":     true,
		},
	}

	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			tmp := t.TempDir()
			wfDir := filepath.Join(tmp, ".github", "workflows")
			if err := os.MkdirAll(wfDir, 0o755); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join("testdata", "ISSUE-410", "github", tc.fixture)
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if err := os.WriteFile(filepath.Join(wfDir, tc.fixture), data, 0o644); err != nil {
				t.Fatal(err)
			}

			pipeline, _, err := githubpkg.ScanGitHubWorkflowsWithProgress("owner/repo", "main", tmp, "", false, true, nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}

			findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}

			hits := make([]string, 0, len(findings))
			for _, f := range findings {
				if f.Code != "ISSUE-410" {
					continue
				}
				hits = append(hits, f.Job)
			}
			sort.Strings(hits)
			expected := append([]string(nil), tc.expectedHits...)
			sort.Strings(expected)
			if !stringSlicesEqual(hits, expected) {
				t.Fatalf("%s: expected %v, got %v", tc.fixture, expected, hits)
			}
		})
	}
}

// TestIssue205_JobVariableOverride flags pipeline jobs that set a
// variable protected by .plumber.yaml.
func TestIssue205_JobVariableOverride(t *testing.T) {
	cfg := map[string]any{
		"jobVariablesOverride": map[string]any{
			"protectedVariables": []string{"PROD_TOKEN"},
		},
	}
	runGitLabPolicyCases(t, "ISSUE-205", []policyCase{
		{"violation_override.gitlab-ci.yml", []string{"deploy"}},
		{"clean.gitlab-ci.yml", nil},
	}, cfg)
}

// TestIssue205_RootVariablesOverride pins the root `variables:` form of the
// rule: the finding belongs to no job, it points at the CI file's root block
// by name, and data.location says root_variables. Before the 2026-09-22
// issues-page review (item 4, ruling R5) the message read `SAST_DISABLED =
// "true" (global variables)` and location was "global", which the platform
// showed verbatim and a reader could not place.
func TestIssue205_RootVariablesOverride(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	pipeline := &ir.NormalizedPipeline{
		Provider:             ir.ProviderGitLab,
		LocalGlobalVariables: map[string]string{"SAST_DISABLED": "true"},
	}
	cfg := map[string]any{
		"jobVariablesOverride": map[string]any{
			"protectedVariables": []string{"SAST_DISABLED"},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got := countCode(findings, "ISSUE-205"); got != 1 {
		t.Fatalf("expected 1 ISSUE-205 finding for the root variables block, got %d: %+v", got, findings)
	}
	for _, f := range findings {
		if f.Code != "ISSUE-205" {
			continue
		}
		const want = "The root `variables:` keyword of the CI configuration overrides the controlled variable `SAST_DISABLED` with \"true\"."
		if f.Message != want {
			t.Errorf("message =\n\t%q\nwant\n\t%q", f.Message, want)
		}
		if f.Job != "" {
			t.Errorf("job = %q, want empty: the root variables block is not a job", f.Job)
		}
		if got := f.Data["location"]; got != "root_variables" {
			t.Errorf("data.location = %#v, want \"root_variables\" (ruling R5)", got)
		}
	}
}

// TestIssue404_WildcardForbiddenVersion locks in legacy go-wildcard
// parity: a `v*` pattern in forbiddenVersions must match `v1.0.0`
// just like the go-wildcard matching the pre-OPA GitLab engine used.
// Hardcoded includes are skipped regardless of ref.
func TestIssue404_WildcardForbiddenVersion(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"includesForbiddenVersions": map[string]any{
			"forbiddenVersions": []string{"v*"},
		},
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		Includes: []ir.Include{
			{Kind: "component", Source: "plumber/a", Ref: "v1.0.0"}, // matches v*
			{Kind: "component", Source: "plumber/b", Ref: "1.0.0"},  // no match
			{Kind: "hardcoded", Source: "plumber/c", Ref: "v9.9.9"}, // skipped (kind)
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	hits := []string{}
	for _, f := range findings {
		if f.Code == "ISSUE-404" {
			path, _ := f.Data["includePath"].(string)
			hits = append(hits, path)
		}
	}
	if len(hits) != 1 || hits[0] != "plumber/a" {
		t.Fatalf("expected only [plumber/a] flagged via wildcard, got %v", hits)
	}
	assertNoJob(t, findings, "ISSUE-404")
}

// Ruling R6 of the 2026-09-22 issues-page review: a configuration that
// never mentions defaultBranchIsForbiddenVersion still treats the default
// branch as a forbidden version. Pinning an include to the branch that
// moves under you is the thing this control exists to catch, so the
// operator has to ask for it NOT to be caught.
func TestIssue404_DefaultBranchIsForbiddenWhenTheKeyIsUnset(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	pipeline := &ir.NormalizedPipeline{
		Provider:      ir.ProviderGitLab,
		DefaultBranch: "main",
		Includes: []ir.Include{
			{Kind: "component", Source: "plumber/a", Ref: "main"},
			{Kind: "component", Source: "plumber/b", Ref: "1.0.0"},
		},
	}
	cases := []struct {
		name string
		cfg  map[string]any
		want []string
	}{
		{
			name: "the key is unset",
			cfg:  map[string]any{"includesForbiddenVersions": map[string]any{"forbiddenVersions": []string{"dev"}}},
			want: []string{"plumber/a"},
		},
		{
			name: "the operator opted out",
			cfg: map[string]any{"includesForbiddenVersions": map[string]any{
				"forbiddenVersions":               []string{"dev"},
				"defaultBranchIsForbiddenVersion": false,
			}},
			want: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := evaluateStrict(engine, context.Background(), pipeline, tc.cfg)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			hits := []string{}
			for _, f := range findings {
				if f.Code == "ISSUE-404" {
					path, _ := f.Data["includePath"].(string)
					hits = append(hits, path)
				}
			}
			if len(hits) != len(tc.want) {
				t.Fatalf("flagged %v, want %v", hits, tc.want)
			}
			for i := range hits {
				if hits[i] != tc.want[i] {
					t.Fatalf("flagged %v, want %v", hits, tc.want)
				}
			}
		})
	}
}

// TestIssue204_SourceAndDotSourcing covers the two patterns that were
// missing from the Rego port: `source script.sh` and `. script.sh`.
// Both re-parse the file as shell, so a tainted variable used in one
// is just as dangerous as `eval`.
func TestIssue204_SourceAndDotSourcing(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"unsafeVariableExpansion": map[string]any{
			"dangerousVariables": []string{"CI_COMMIT_MESSAGE"},
			"allowedPatterns":    []string{},
		},
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		Jobs: []ir.Job{
			{Name: "src", Scripts: []string{`source ${CI_COMMIT_MESSAGE}`}},
			{Name: "dot", Scripts: []string{`. ${CI_COMMIT_MESSAGE}`}},
			{Name: "comment", Scripts: []string{`# eval $CI_COMMIT_MESSAGE`}}, // skipped
			{Name: "echo", Scripts: []string{`echo $CI_COMMIT_MESSAGE`}},      // safe
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	hits := []string{}
	for _, f := range findings {
		if f.Code == "ISSUE-204" {
			hits = append(hits, f.Job)
		}
	}
	sort.Strings(hits)
	want := []string{"dot", "src"}
	if !stringSlicesEqual(hits, want) {
		t.Fatalf("expected %v, got %v", want, hits)
	}
}

// TestIssue204_VariableWordBoundary locks in the legacy regex
// `\$VAR(?:[^a-zA-Z0-9_]|$)` so `$CI_COMMIT_MESSAGE` is flagged but
// `$CI_COMMIT_MESSAGE_OTHER` is not. The naive `contains` form (the
// previous Rego implementation) over-matched.
func TestIssue204_VariableWordBoundary(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"unsafeVariableExpansion": map[string]any{
			"dangerousVariables": []string{"CI_COMMIT_BRANCH"},
			"allowedPatterns":    []string{},
		},
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		Jobs: []ir.Job{
			{Name: "exact", Scripts: []string{`eval "$CI_COMMIT_BRANCH"`}},
			{Name: "prefix-only", Scripts: []string{`eval "$CI_COMMIT_BRANCH_OTHER"`}},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	hits := []string{}
	for _, f := range findings {
		if f.Code == "ISSUE-204" {
			hits = append(hits, f.Job)
		}
	}
	if len(hits) != 1 || hits[0] != "exact" {
		t.Fatalf("expected only [exact] flagged, got %v", hits)
	}
}

// TestIssue204_MultipleDangerousVariablesOnOneLine pins the crash
// reported against v0.4.41: `_dangerous_variable_in_line` was a complete
// function, so a script line naming TWO configured dangerous variables
// made it yield two values and OPA aborted the module with
// eval_conflict_error. Because the engine, before #489, returned on the first
// module error, that one line discarded the findings of EVERY policy and
// the run silently scored 100/100. The default config ships ten
// dangerous variables, several of which routinely co-occur on one line
// (CI_COMMIT_REF_NAME with CI_COMMIT_REF_SLUG or CI_COMMIT_BRANCH), so
// this was reachable on ordinary pipelines.
//
// Each dangerous variable on the line is its own injection vector and
// gets its own finding. Reporting only one would have to guess which is
// the real sink: on `echo "$CI_COMMIT_MESSAGE" && source
// "./ci/$CI_COMMIT_REF_NAME.sh"` the safe echo comes first in config
// order, and naming it invites a reviewer to dismiss a true positive.
func TestIssue204_MultipleDangerousVariablesOnOneLine(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"unsafeVariableExpansion": map[string]any{
			// Config order matters: the safe one is listed first, so a
			// first-match-wins rule would report CI_COMMIT_MESSAGE and
			// stay silent about the variable actually in the sink.
			"dangerousVariables": []string{"CI_COMMIT_MESSAGE", "CI_COMMIT_REF_NAME"},
			"allowedPatterns":    []string{},
		},
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		Jobs: []ir.Job{
			{Name: "deploy", Scripts: []string{`echo "$CI_COMMIT_MESSAGE" && source "./ci/$CI_COMMIT_REF_NAME.sh"`}},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	got := []string{}
	for _, f := range findings {
		if f.Code == "ISSUE-204" {
			name, _ := f.Data["variableName"].(string)
			got = append(got, name)
		}
	}
	sort.Strings(got)
	want := []string{"CI_COMMIT_MESSAGE", "CI_COMMIT_REF_NAME"}
	if !stringSlicesEqual(got, want) {
		t.Fatalf("expected one finding per dangerous variable %v, got %v", want, got)
	}
}

// TestIssue204_NoConfigNoFindings pins that the control stays silent when
// no dangerousVariables are configured, so the set-based rule above does
// not start flagging every shell re-parse on a config that never enabled
// the control.
func TestIssue204_NoConfigNoFindings(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		Jobs: []ir.Job{
			{Name: "deploy", Scripts: []string{`eval "$CI_COMMIT_MESSAGE"`}},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	for _, f := range findings {
		if f.Code == "ISSUE-204" {
			t.Fatalf("no dangerousVariables configured, expected no ISSUE-204, got %+v", f)
		}
	}
}

// TestIssue412_DindLatestAndRegistryPrefix locks in two legacy
// behaviours of isDindImage: `docker:latest` is dind, and a
// registry-prefixed `<host>/docker:dind` is dind. A non-`docker`
// image with `dind` in the tag (e.g. `nginx:dind`) must NOT match.
func TestIssue412_DindLatestAndRegistryPrefix(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		Jobs: []ir.Job{
			{Name: "latest", Services: []ir.Image{{Name: "docker", Tag: "latest"}}},
			{Name: "registry-dind", Services: []ir.Image{{Name: "registry.gitlab.com/group/docker", Tag: "dind"}}},
			{Name: "bare-docker", Services: []ir.Image{{Name: "docker"}}},            // no tag → not dind
			{Name: "nginx-dind", Services: []ir.Image{{Name: "nginx", Tag: "dind"}}}, // wrong name → not dind
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	hits := []string{}
	for _, f := range findings {
		if f.Code == "ISSUE-412" {
			hits = append(hits, f.Job)
		}
	}
	sort.Strings(hits)
	want := []string{"latest", "registry-dind"}
	if !stringSlicesEqual(hits, want) {
		t.Fatalf("expected %v, got %v", want, hits)
	}
}

// TestIssue412_OneFindingPerJob mirrors the legacy `break` after the
// first matched dind service. Even with two dind services on the same
// job, the policy must emit a single finding.
func TestIssue412_OneFindingPerJob(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		Jobs: []ir.Job{{
			Name: "build",
			Services: []ir.Image{
				{Name: "docker", Tag: "27-dind"},
				{Name: "docker", Tag: "dind"},
			},
		}},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	count := 0
	for _, f := range findings {
		if f.Code == "ISSUE-412" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected exactly 1 ISSUE-412 finding, got %d", count)
	}
}

// TestIssue203_TruthyAndCaseInsensitive locks in legacy parity:
//   - Variable name comparison is case-insensitive (`ci_debug_trace`
//     matches `CI_DEBUG_TRACE`).
//   - Truthy values are `true`, `1`, `yes` (case-insensitive,
//     trimmed).
//   - When forbiddenVariables is empty / cfg absent, no findings fire
//     (the legacy GetConf path skips the control).
func TestIssue203_TruthyAndCaseInsensitive(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"debugTrace": map[string]any{
			"forbiddenVariables": []string{"CI_DEBUG_TRACE"},
		},
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		Jobs: []ir.Job{
			{Name: "lower", Variables: map[string]string{"ci_debug_trace": "true"}},
			{Name: "one", Variables: map[string]string{"CI_DEBUG_TRACE": "1"}},
			{Name: "yes-padded", Variables: map[string]string{"CI_DEBUG_TRACE": " YES "}},
			{Name: "off", Variables: map[string]string{"CI_DEBUG_TRACE": "false"}},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	hits := []string{}
	for _, f := range findings {
		if f.Code == "ISSUE-203" {
			hits = append(hits, f.Job)
		}
	}
	sort.Strings(hits)
	want := []string{"lower", "one", "yes-padded"}
	if !stringSlicesEqual(hits, want) {
		t.Fatalf("expected %v, got %v", want, hits)
	}

	// No cfg → no findings (legacy parity: control is skipped when
	// forbiddenVariables is empty / unset).
	noCfg, err := evaluateStrict(engine, context.Background(), pipeline, nil)
	if err != nil {
		t.Fatalf("evaluate (no cfg): %v", err)
	}
	for _, f := range noCfg {
		if f.Code == "ISSUE-203" {
			t.Fatalf("expected no ISSUE-203 findings without cfg, got %+v", f)
		}
	}
}

// TestIssue203_RootVariablesDebugTrace pins the root `variables:` form of the
// rule: the finding belongs to no job, it points at the CI file's root block by
// name, and data.location says root_variables. The message and the location
// follow ISSUE-205's root form exactly: ruling R5 of the 2026-09-22 issues-page
// review names the concept, a root `variables:` override, and both codes
// carried the same "global" spelling for it.
func TestIssue203_RootVariablesDebugTrace(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	pipeline := &ir.NormalizedPipeline{
		Provider:        ir.ProviderGitLab,
		GlobalVariables: map[string]string{"CI_DEBUG_TRACE": "true"},
	}
	cfg := map[string]any{
		"debugTrace": map[string]any{
			"forbiddenVariables": []string{"CI_DEBUG_TRACE"},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got := countCode(findings, "ISSUE-203"); got != 1 {
		t.Fatalf("expected 1 ISSUE-203 finding for the root variables block, got %d: %+v", got, findings)
	}
	for _, f := range findings {
		if f.Code != "ISSUE-203" {
			continue
		}
		const want = "The root `variables:` keyword of the CI configuration sets the debug variable `CI_DEBUG_TRACE` to \"true\"."
		if f.Message != want {
			t.Errorf("message =\n\t%q\nwant\n\t%q", f.Message, want)
		}
		if f.Job != "" {
			t.Errorf("job = %q, want empty: the root variables block is not a job", f.Job)
		}
		if got := f.Data["location"]; got != "root_variables" {
			t.Errorf("data.location = %#v, want \"root_variables\" (ruling R5)", got)
		}
	}
}

// TestIssue203_GitHubDebugVariables covers the GitHub side of the
// shared `pipelineMustNotEnableDebugTrace` rule. The GitHub collector
// folds workflow / job / step-level `env:` blocks into the per-job
// Variables map, so the same rule that catches `CI_DEBUG_TRACE` on
// GitLab catches `ACTIONS_STEP_DEBUG` / `ACTIONS_RUNNER_DEBUG` on
// GitHub. Verifies positive (truthy), negative (off), and disabled-
// when-no-cfg behaviour for the GitHub provider.
func TestIssue203_GitHubDebugVariables(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"debugTrace": map[string]any{
			"forbiddenVariables": []string{"ACTIONS_STEP_DEBUG", "ACTIONS_RUNNER_DEBUG"},
		},
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitHub,
		Jobs: []ir.Job{
			{Name: "build/step-debug", Variables: map[string]string{"ACTIONS_STEP_DEBUG": "true"}},
			{Name: "build/runner-debug", Variables: map[string]string{"actions_runner_debug": "1"}},
			{Name: "build/off", Variables: map[string]string{"ACTIONS_STEP_DEBUG": "false"}},
			{Name: "build/expr", Variables: map[string]string{"ACTIONS_STEP_DEBUG": "${{ vars.enable_debug }}"}},
			{Name: "build/github-env", Scripts: []string{`echo "ACTIONS_RUNNER_DEBUG=true" >> $GITHUB_ENV`}},
			{Name: "build/no-vars"},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	hits := map[string]int{}
	for _, f := range findings {
		if f.Code != "ISSUE-203" {
			continue
		}
		hits[f.Job]++
		if f.Severity != "critical" {
			t.Fatalf("ISSUE-203 must always emit critical (matches codes.go canonical severity), got %q on job %q", f.Severity, f.Job)
		}
	}
	wantJobs := []string{"build/expr", "build/github-env", "build/runner-debug", "build/step-debug"}
	for _, j := range wantJobs {
		if hits[j] == 0 {
			t.Fatalf("expected ISSUE-203 on job %q, got hits=%v", j, hits)
		}
	}
	if hits["build/off"] > 0 || hits["build/no-vars"] > 0 {
		t.Fatalf("unexpected ISSUE-203 on clean jobs, got hits=%v", hits)
	}

	// Without cfg the GitHub side stays silent too (same skip as GitLab).
	noCfg, err := evaluateStrict(engine, context.Background(), pipeline, nil)
	if err != nil {
		t.Fatalf("evaluate (no cfg): %v", err)
	}
	for _, f := range noCfg {
		if f.Code == "ISSUE-203" {
			t.Fatalf("ISSUE-203 must abstain when cfg is missing; got %+v", f)
		}
	}
}

// TestIssue203_GitHubDebugTrace_CollectorIntegration exercises expression
// and $GITHUB_ENV bypass paths end-to-end through ScanGitHubWorkflowsWithProgress.
func TestIssue203_GitHubDebugTrace_CollectorIntegration(t *testing.T) {
	tmp := t.TempDir()
	wfDir := filepath.Join(tmp, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	workflow := `name: debug-hardening
on: push
jobs:
  expr:
    runs-on: ubuntu-latest
    env:
      ACTIONS_STEP_DEBUG: ${{ vars.enable_debug }}
    steps:
      - run: echo hi
  github-env:
    runs-on: ubuntu-latest
    steps:
      - run: echo "ACTIONS_RUNNER_DEBUG=true" >> $GITHUB_ENV
  clean:
    runs-on: ubuntu-latest
    steps:
      - run: echo "BUILD_MODE=release" >> $GITHUB_ENV
`
	if err := os.WriteFile(filepath.Join(wfDir, "debug.yml"), []byte(workflow), 0o644); err != nil {
		t.Fatal(err)
	}
	pipeline, partial, err := githubpkg.ScanGitHubWorkflowsWithProgress("owner/repo", "main", tmp, "", false, true, nil)
	if err != nil || len(partial) != 0 {
		t.Fatalf("scan: err=%v partial=%v", err, partial)
	}
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load policies: %v", err)
	}
	cfg := map[string]any{
		"debugTrace": map[string]any{
			"forbiddenVariables": []string{"ACTIONS_STEP_DEBUG", "ACTIONS_RUNNER_DEBUG"},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	hits := map[string]int{}
	for _, f := range findings {
		if f.Code == "ISSUE-203" {
			hits[f.Job]++
		}
	}
	if hits["debug/expr"] == 0 || hits["debug/github-env"] == 0 {
		t.Fatalf("expected findings on debug/expr and debug/github-env, got %v", hits)
	}
	if hits["debug/clean"] > 0 {
		t.Fatalf("unexpected ISSUE-203 on clean job, got %v", hits)
	}
}

// TestIssue101_VarNotationAndUnknownRegistry locks in two legacy
// parity guarantees:
//   - `${VAR}` and `$VAR` notations normalize to the same form before
//     glob matching, so a pattern written either way matches a
//     reference written the other way.
//   - The "unknown" registry literal emitted by the GitLab image
//     collector is treated as no registry, so the trustedUrls glob
//     compares against just `name:tag`.
func TestIssue101_VarNotationAndUnknownRegistry(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	t.Run("var_notation_normalised", func(t *testing.T) {
		cfg := map[string]any{
			"imageAuthorizedSources": map[string]any{
				"trustedUrls": []string{"registry.company.com/${PROJECT}/*"},
			},
		}
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitLab,
			Jobs: []ir.Job{{
				Name: "build",
				// Reference written with $PROJECT (no braces) — must still match.
				Image: &ir.Image{Name: "$PROJECT/app", Tag: "1.0", Registry: "registry.company.com"},
			}},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		for _, f := range findings {
			if f.Code == "ISSUE-101" {
				t.Fatalf("expected match after var-notation normalisation, got finding %+v", f)
			}
		}
	})

	t.Run("unknown_registry_treated_as_no_registry", func(t *testing.T) {
		cfg := map[string]any{
			"imageAuthorizedSources": map[string]any{
				"trustedUrls": []string{"local-image:*"},
			},
		}
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitLab,
			Jobs: []ir.Job{{
				Name:  "build",
				Image: &ir.Image{Name: "local-image", Tag: "1.0", Registry: "unknown"},
			}},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		for _, f := range findings {
			if f.Code == "ISSUE-101" {
				t.Fatalf("expected unknown-registry image to match `local-image:*` glob, got %+v", f)
			}
		}
	})
}

type policyCase struct {
	file            string
	expectedJobHits []string
}

// runGitLabPolicyCases is a shared test harness for policies exercised
// via GitLab .gitlab-ci.yml fixtures under
// testdata/<code>/gitlab/. cfg (optional) is passed as input.config.
func runGitLabPolicyCases(t *testing.T, code string, cases []policyCase, cfg map[string]any) {
	t.Helper()
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	dir := filepath.Join("testdata", code, "gitlab")
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(dir, c.file))
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			pipeline := parseGitLabCI(t, data)
			findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			hits := make([]string, 0)
			for _, f := range findings {
				if f.Code != code {
					continue
				}
				hits = append(hits, f.Job)
			}
			sort.Strings(hits)
			expected := append([]string(nil), c.expectedJobHits...)
			sort.Strings(expected)
			if !stringSlicesEqual(hits, expected) {
				t.Fatalf("%s/%s: expected %v, got %v", code, c.file, expected, hits)
			}
		})
	}
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestIssue408_ComponentMissing pins row 107 (platform QUESTIONS,
// 2026-09-18): when no requiredGroups alternative is satisfied, the rule emits
// ONE finding for the whole policy, carrying every still-missing component as
// data (one list per alternative, in config order), the way v1 reported it. A
// satisfied group keeps the rule silent.
func TestIssue408_ComponentMissing(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"pipelineMustIncludeComponent": map[string]any{
			"requiredGroups": []any{
				[]any{"components/sast/sast", "components/secret-detection/secret-detection"},
				[]any{"your-org/full-security/full-security"},
			},
		},
	}

	t.Run("no group satisfied names every missing component once", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitLab,
			Includes: []ir.Include{
				{Kind: "project", Source: "group/templates/ci.yml", Path: "group/templates/ci.yml"},
			},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		assertOneMissingGroupsFinding(t, findings, "ISSUE-408",
			"The pipeline includes none of the required components.",
			[][]string{
				{"components/sast/sast", "components/secret-detection/secret-detection"},
				{"your-org/full-security/full-security"},
			},
			"componentPath")
	})

	t.Run("a half-satisfied group reports only what it still misses", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitLab,
			Includes: []ir.Include{
				{Kind: "component", Source: "gitlab.example.com/components/sast/sast@1.0.0", Path: "components/sast/sast"},
			},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		assertOneMissingGroupsFinding(t, findings, "ISSUE-408",
			"The pipeline includes none of the required components.",
			[][]string{
				{"components/secret-detection/secret-detection"},
				{"your-org/full-security/full-security"},
			},
			"componentPath")
	})

	t.Run("a satisfied group silences the rule", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitLab,
			Includes: []ir.Include{
				{Kind: "component", Source: "gitlab.example.com/your-org/full-security/full-security@2.0.0", Path: "your-org/full-security/full-security"},
			},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		for _, f := range findings {
			if f.Code == "ISSUE-408" {
				t.Errorf("second group satisfied; the rule must stay silent, got %+v", f)
			}
		}
	})
}

// TestIssue409_ComponentOverridden flags required components whose
// jobs were overridden with forbidden CI/CD keys.
func TestIssue409_ComponentOverridden(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"pipelineMustIncludeComponent": map[string]any{
			"requiredGroups": []any{
				[]any{"components/sast/sast"},
			},
		},
	}
	// Values is the whole local job block: the keys the override regex
	// matched AND the ones it did not ("variables" here). None of it may
	// reach the finding.
	overridden := []ir.OverriddenJob{{
		Name: "sast",
		Keys: []string{"script", "rules"},
		Values: map[string]any{
			"script":    []any{"./deploy-to-prod.sh"},
			"rules":     []any{map[string]any{"when": "always"}},
			"variables": map[string]any{"TARGET": "deploy-to-prod"},
		},
	}}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		Includes: []ir.Include{
			{
				Kind:                "component",
				Source:              "gitlab.example.com/components/sast/sast@1.0.0",
				Path:                "components/sast/sast",
				OverriddenJobs:      overridden,
				OverrideFingerprint: ir.OverrideFingerprint(overridden),
			},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	hits := 0
	for _, f := range findings {
		if f.Code == "ISSUE-409" {
			hits++
		}
	}
	if hits != 1 {
		t.Fatalf("expected 1 ISSUE-409 finding, got %d", hits)
	}
	assertSubjectKey(t, findings, "ISSUE-409", "componentPath", []string{"components/sast/sast"})
	assertNoJob(t, findings, "ISSUE-409")
	assertOverrideEvidence(t, findings, "ISSUE-409", ir.OverrideFingerprint(overridden),
		`[{"keys":["script","rules"],"name":"sast"}]`, "deploy-to-prod")

	// Row 85 (platform QUESTIONS, 2026-09-16): the override evidence is
	// evidence, not a precondition. An include whose fingerprint or key list
	// the collector could not produce is still an overridden component, so the
	// finding must come out with a thinner payload rather than disappear.
	// component_overridden.rego is an independent copy of the template rule,
	// so it needs its own guard: the template one cannot hold this rule open.
	t.Run("evidence missing still denies", func(t *testing.T) {
		thin := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitLab,
			Includes: []ir.Include{
				{
					Kind:           "component",
					Source:         "gitlab.example.com/components/sast/sast@1.0.0",
					Path:           "components/sast/sast",
					OverriddenJobs: []ir.OverriddenJob{{Name: "build"}},
				},
			},
		}
		thinFindings, err := evaluateStrict(engine, context.Background(), thin, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		hits := 0
		for _, f := range thinFindings {
			if f.Code != "ISSUE-409" {
				continue
			}
			hits++
			if got, ok := f.Data["overrideFingerprint"].(string); !ok || got != "" {
				t.Errorf("ISSUE-409: overrideFingerprint = %v, want an empty string", f.Data["overrideFingerprint"])
			}
			gotJobs, err := json.Marshal(f.Data["overriddenJobs"])
			if err != nil {
				t.Fatalf("marshal overriddenJobs: %v", err)
			}
			if string(gotJobs) != `[{"keys":[],"name":"build"}]` {
				t.Errorf("ISSUE-409: overriddenJobs = %s, want the job with an empty key list", gotJobs)
			}
		}
		if hits != 1 {
			t.Fatalf("expected 1 ISSUE-409 finding on an include without override evidence, got %d", hits)
		}
	})
}

// TestIssue405_TemplateMissing pins row 107 (platform QUESTIONS, 2026-09-18):
// a pipeline that satisfies no required-template alternative produces ONE
// finding for the rule, carrying every missing template as data, one list per
// alternative in config order. Template includes (project/remote/local/
// template) are considered; components and hardcoded origins are ignored.
func TestIssue405_TemplateMissing(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"pipelineMustIncludeTemplate": map[string]any{
			"requiredGroups": []any{
				[]any{"templates/go/go", "templates/trivy/trivy"},
				[]any{"templates/full-security/full-security"},
			},
		},
	}

	t.Run("no group satisfied names every missing template once", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitLab,
			Includes: []ir.Include{
				// a component must NOT satisfy a template requirement
				{Kind: "component", Source: "gitlab.example.com/components/trivy/trivy@1.0.0", Path: "components/trivy/trivy"},
			},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		assertOneMissingGroupsFinding(t, findings, "ISSUE-405",
			"The pipeline includes none of the required templates.",
			[][]string{
				{"templates/go/go", "templates/trivy/trivy"},
				{"templates/full-security/full-security"},
			},
			"templatePath")
	})

	t.Run("a half-satisfied group reports only what it still misses", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitLab,
			Includes: []ir.Include{
				{Kind: "project", Source: "group/templates/templates/go/go.yml", Path: "group/templates/templates/go/go.yml", AltPath: "templates/go/go"},
				{Kind: "component", Source: "gitlab.example.com/components/trivy/trivy@1.0.0", Path: "components/trivy/trivy"},
			},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		assertOneMissingGroupsFinding(t, findings, "ISSUE-405",
			"The pipeline includes none of the required templates.",
			[][]string{
				{"templates/trivy/trivy"},
				{"templates/full-security/full-security"},
			},
			"templatePath")
	})

	t.Run("a satisfied group silences the rule", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitLab,
			Includes: []ir.Include{
				{Kind: "project", Source: "group/templates/full-security.yml", Path: "group/templates/full-security.yml", AltPath: "templates/full-security/full-security"},
			},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		for _, f := range findings {
			if f.Code == "ISSUE-405" {
				t.Errorf("second group satisfied; the rule must stay silent, got %+v", f)
			}
		}
	})
}

// TestIssue405_TemplateMissing_MatchesByTemplateIdentity covers the
// repository layout where the template's file path in its source project has
// nothing to do with the name its version tags are pinned under:
// `project: bigtech-150/templates/hub, ref: gitleaks@1.2.2, file: /jobs/gitleaks/gitleaks.yml`.
// GitLab serves the include's location as `jobs/gitleaks/gitleaks.yml`, so
// neither Path nor its extension-less AltPath ever equals the required
// template name "gitleaks" - only the include's own TemplatePath (the
// identity the collector reads off the ref) does.
func TestIssue405_TemplateMissing_MatchesByTemplateIdentity(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	include := ir.Include{
		Kind:         "project",
		Source:       "jobs/gitleaks/gitleaks.yml",
		Path:         "jobs/gitleaks/gitleaks.yml",
		AltPath:      "jobs/gitleaks/gitleaks",
		TemplatePath: "gitleaks",
	}

	t.Run("the required template's own identity satisfies the group", func(t *testing.T) {
		cfg := map[string]any{
			"pipelineMustIncludeTemplate": map[string]any{
				"requiredGroups": []any{
					[]any{"gitleaks"},
				},
			},
		}
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitLab,
			Includes: []ir.Include{include},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		for _, f := range findings {
			if f.Code == "ISSUE-405" {
				t.Errorf("the template's own identity satisfies the group; the rule must stay silent, got %+v", f)
			}
		}
	})

	t.Run("a different required template still reports missing", func(t *testing.T) {
		cfg := map[string]any{
			"pipelineMustIncludeTemplate": map[string]any{
				"requiredGroups": []any{
					[]any{"other"},
				},
			},
		}
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitLab,
			Includes: []ir.Include{include},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		assertOneMissingGroupsFinding(t, findings, "ISSUE-405",
			"The pipeline includes none of the required templates.",
			[][]string{{"other"}},
			"templatePath")
	})
}

// TestIssue406_TemplateOverridden flags required templates whose
// jobs were overridden locally.
func TestIssue406_TemplateOverridden(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"pipelineMustIncludeTemplate": map[string]any{
			"requiredGroups": []any{
				[]any{"templates/go/go"},
			},
		},
	}
	// Values is the whole local job block, matched keys and unmatched ones
	// alike; the finding carries the names and the keys, never the content.
	overridden := []ir.OverriddenJob{
		{Name: "build", Keys: []string{"script"}, Values: map[string]any{
			"script":    []any{"make"},
			"variables": map[string]any{"BUILD_CMD": "make release"},
		}},
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		Includes: []ir.Include{
			{
				Kind:                "project",
				Source:              "group/templates/templates/go/go.yml",
				Path:                "group/templates/templates/go/go.yml",
				AltPath:             "templates/go/go",
				OverriddenJobs:      overridden,
				OverrideFingerprint: ir.OverrideFingerprint(overridden),
			},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	hits := 0
	for _, f := range findings {
		if f.Code == "ISSUE-406" {
			hits++
		}
	}
	if hits != 1 {
		t.Fatalf("expected 1 ISSUE-406 finding, got %d", hits)
	}
	assertSubjectKey(t, findings, "ISSUE-406", "templatePath", []string{"templates/go/go"})
	assertNoJob(t, findings, "ISSUE-406")
	assertOverrideEvidence(t, findings, "ISSUE-406", ir.OverrideFingerprint(overridden),
		`[{"keys":["script"],"name":"build"}]`, "make")

	// Row 85 (platform QUESTIONS, 2026-09-16): the override evidence is
	// evidence, not a precondition. An include whose fingerprint or key list
	// the collector could not produce is still an overridden template, so the
	// finding must come out with a thinner payload rather than disappear.
	t.Run("evidence missing still denies", func(t *testing.T) {
		thin := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitLab,
			Includes: []ir.Include{
				{
					Kind:           "project",
					Source:         "group/templates/templates/go/go.yml",
					Path:           "group/templates/templates/go/go.yml",
					AltPath:        "templates/go/go",
					OverriddenJobs: []ir.OverriddenJob{{Name: "build"}},
				},
			},
		}
		thinFindings, err := evaluateStrict(engine, context.Background(), thin, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		hits := 0
		for _, f := range thinFindings {
			if f.Code != "ISSUE-406" {
				continue
			}
			hits++
			if got, ok := f.Data["overrideFingerprint"].(string); !ok || got != "" {
				t.Errorf("ISSUE-406: overrideFingerprint = %v, want an empty string", f.Data["overrideFingerprint"])
			}
			gotJobs, err := json.Marshal(f.Data["overriddenJobs"])
			if err != nil {
				t.Fatalf("marshal overriddenJobs: %v", err)
			}
			if string(gotJobs) != `[{"keys":[],"name":"build"}]` {
				t.Errorf("ISSUE-406: overriddenJobs = %s, want the job with an empty key list", gotJobs)
			}
		}
		if hits != 1 {
			t.Fatalf("expected 1 ISSUE-406 finding on an include without override evidence, got %d", hits)
		}
	})

	// Same repository layout as TestIssue405_TemplateMissing_MatchesByTemplateIdentity:
	// the required template's file path has nothing to do with the name its
	// tags are pinned under, so only TemplatePath (the include's own
	// identity) can match the required name.
	t.Run("matches by template identity when the file path does not", func(t *testing.T) {
		idCfg := map[string]any{
			"pipelineMustIncludeTemplate": map[string]any{
				"requiredGroups": []any{
					[]any{"gitleaks"},
				},
			},
		}
		idOverridden := []ir.OverriddenJob{{Name: "scan", Keys: []string{"image"}}}
		idPipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitLab,
			Includes: []ir.Include{
				{
					Kind:                "project",
					Source:              "jobs/gitleaks/gitleaks.yml",
					Path:                "jobs/gitleaks/gitleaks.yml",
					AltPath:             "jobs/gitleaks/gitleaks",
					TemplatePath:        "gitleaks",
					OverriddenJobs:      idOverridden,
					OverrideFingerprint: ir.OverrideFingerprint(idOverridden),
				},
			},
		}
		idFindings, err := evaluateStrict(engine, context.Background(), idPipeline, idCfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		hits := 0
		for _, f := range idFindings {
			if f.Code == "ISSUE-406" {
				hits++
			}
		}
		if hits != 1 {
			t.Fatalf("expected 1 ISSUE-406 finding matched by template identity, got %d", hits)
		}
	})
}

// TestIssue302_SecretsInherit flags reusable-workflow calls that
// forward every caller secret via `secrets: inherit`. Explicit
// per-secret mappings and regular (non-reusable) jobs stay silent.
func TestIssue302_SecretsInherit(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_inherit.yml", []string{"violation_inherit/call"}},
		{"clean_named.yml", nil},
		{"clean_regular_job.yml", nil},
	}

	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			tmp := t.TempDir()
			wfDir := filepath.Join(tmp, ".github", "workflows")
			if err := os.MkdirAll(wfDir, 0o755); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join("testdata", "ISSUE-302", "github", tc.fixture)
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if err := os.WriteFile(filepath.Join(wfDir, tc.fixture), data, 0o644); err != nil {
				t.Fatal(err)
			}
			pipeline, _, err := githubpkg.ScanGitHubWorkflowsWithProgress("owner/repo", "main", tmp, "", false, true, nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			hits := make([]string, 0)
			for _, f := range findings {
				if f.Code != "ISSUE-302" {
					continue
				}
				hits = append(hits, f.Job)
			}
			sort.Strings(hits)
			expected := append([]string(nil), tc.expectedHits...)
			sort.Strings(expected)
			if !stringSlicesEqual(hits, expected) {
				t.Fatalf("%s: expected %v, got %v", tc.fixture, expected, hits)
			}
		})
	}
}

// TestIssue309_OverprovisionedSecrets flags jobs that serialise the
// entire `secrets` context via toJson/toJSON and pass it into a
// step's script, env binding, or action `with:` input. The scoped
// pattern `${{ secrets.NAME }}` stays silent.
func TestIssue309_OverprovisionedSecrets(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_env.yml", []string{"violation_env/call"}},
		{"violation_run_script.yml", []string{"violation_run_script/dump"}},
		{"violation_with.yml", []string{"violation_with/deploy"}},
		{"clean_scoped.yml", nil},
	}

	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			tmp := t.TempDir()
			wfDir := filepath.Join(tmp, ".github", "workflows")
			if err := os.MkdirAll(wfDir, 0o755); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join("testdata", "ISSUE-309", "github", tc.fixture)
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if err := os.WriteFile(filepath.Join(wfDir, tc.fixture), data, 0o644); err != nil {
				t.Fatal(err)
			}
			pipeline, _, err := githubpkg.ScanGitHubWorkflowsWithProgress("owner/repo", "main", tmp, "", false, true, nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			hits := make([]string, 0)
			for _, f := range findings {
				if f.Code != "ISSUE-309" {
					continue
				}
				hits = append(hits, f.Job)
			}
			sort.Strings(hits)
			expected := append([]string(nil), tc.expectedHits...)
			sort.Strings(expected)
			if !stringSlicesEqual(hits, expected) {
				t.Fatalf("%s: expected %v, got %v", tc.fixture, expected, hits)
			}
		})
	}
}

// TestIssue209_GitHubEnvInjection flags `run:` steps that write a
// user-controlled GitHub template expression into $GITHUB_ENV or
// $GITHUB_PATH. The env-binding pattern (bind through env: then
// dereference the shell variable on the redirect line) must stay
// silent — it is the canonical remediation.
func TestIssue209_GitHubEnvInjection(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		// Violations — each MUST flag.
		{"violation_event_to_env.yml", []string{"violation_event_to_env/build"}},
		{"violation_head_ref_to_path.yml", []string{"violation_head_ref_to_path/deploy"}},
		{"violation_quoted_sink.yml", []string{"violation_quoted_sink/bad"}},
		{"violation_tee_path.yml", []string{"violation_tee_path/bad"}},
		{"violation_brace_env.yml", []string{"violation_brace_env/bad"}},
		{"violation_message.yml", []string{"violation_message/bad"}},
		{"violation_fork_default_branch.yml", []string{"violation_fork_default_branch/bad"}},
		// Env-bound: the env: binding satisfies ISSUE-207 (no command injection)
		// but NOT 209 — a newline still poisons $GITHUB_ENV, any value poisons PATH.
		{"violation_env_bound_body.yml", []string{"violation_env_bound_body/bad"}},
		{"violation_env_bound_path.yml", []string{"violation_env_bound_path/bad"}},
		// Split sink/dereference: the redirect and the $VAR are on different
		// lines of the run block (heredoc), so per-line matching misses it, but
		// the body still lands in $GITHUB_ENV.
		{"violation_env_bound_heredoc.yml", []string{"violation_env_bound_heredoc/bad"}},
		// base64 present on the line, but applied to an unrelated substitution,
		// not to the untrusted var — must not be suppressed. Covered in both
		// orders: base64 after the var, and base64 before it.
		{"violation_base64_elsewhere.yml", []string{"violation_base64_elsewhere/bad"}},
		{"violation_base64_before.yml", []string{"violation_base64_before/bad"}},
		// || expands to an operand: the body itself lands in $GITHUB_ENV (#624).
		{"violation_boolean_operand_to_env.yml", []string{"violation_boolean_operand_to_env/bad"}},
		{"violation_boolean_operand_env_bound.yml", []string{"violation_boolean_operand_env_bound/heredoc", "violation_boolean_operand_env_bound/redirect"}},
		// An index holding a literal reads the field it names.
		{"violation_index_to_env.yml", []string{"violation_index_to_env/bad"}},
		// A number as an index keeps the field after it.
		{"violation_index_number_to_env.yml", []string{"violation_index_number_to_env/bad"}},
		// Clean — each MUST stay silent (true-negative / false-positive guards).
		{"clean_env_binding.yml", nil},             // env-bound title (single-line) to $GITHUB_ENV
		{"clean_env_bound_ref_to_env.yml", nil},    // env-bound ref (single-line) to $GITHUB_ENV
		{"clean_env_base64.yml", nil},              // env-bound body, but base64-encoded
		{"clean_literal.yml", nil},                 // static value
		{"clean_pr_number.yml", nil},               // numeric field, not injectable
		{"clean_head_sha.yml", nil},                // SHA, not injectable
		{"clean_action_enum.yml", nil},             // enum, not injectable
		{"clean_base_default_branch.yml", nil},     // base repo metadata (#230), not the fork's
		{"clean_tojson.yml", nil},                  // toJSON escapes the newline
		{"clean_cross_line.yml", nil},              // sink and expression on different lines
		{"clean_boolean_to_env.yml", nil},          // comparison / contains() is true or false (#624)
		{"clean_and_left_operand_to_env.yml", nil}, // the left operand of && only comes out empty (#624)
	}

	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			tmp := t.TempDir()
			wfDir := filepath.Join(tmp, ".github", "workflows")
			if err := os.MkdirAll(wfDir, 0o755); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join("testdata", "ISSUE-209", "github", tc.fixture)
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if err := os.WriteFile(filepath.Join(wfDir, tc.fixture), data, 0o644); err != nil {
				t.Fatal(err)
			}
			pipeline, _, err := githubpkg.ScanGitHubWorkflowsWithProgress("owner/repo", "main", tmp, "", false, true, nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			hits := make([]string, 0)
			for _, f := range findings {
				if f.Code != "ISSUE-209" {
					continue
				}
				hits = append(hits, f.Job)
			}
			sort.Strings(hits)
			expected := append([]string(nil), tc.expectedHits...)
			sort.Strings(expected)
			if !stringSlicesEqual(hits, expected) {
				t.Fatalf("%s: expected %v, got %v", tc.fixture, expected, hits)
			}
		})
	}
}

// TestIssue209UnsafePatternsMatchTemplateInjection enforces that the
// github-env-injection rule's untrusted-expression list stays byte-identical
// to the template-injection rule's. The OPA engine compiles each policy in
// isolation so they cannot share a symbol; this guards against the two
// drifting (which previously let ISSUE-209 over-match numeric/enum fields).
func TestIssue209UnsafePatternsMatchTemplateInjection(t *testing.T) {
	got := extractRegoUnsafePatterns(t, "github_env_injection.rego")
	want := extractRegoUnsafePatterns(t, "template_injection.rego")
	if len(want) == 0 {
		t.Fatal("extracted zero patterns from template_injection.rego — extractor is broken")
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("github_env_injection.rego unsafe_patterns drifted from template_injection.rego.\n  209: %q\n  207: %q", got, want)
	}
}

// extractRegoUnsafePatterns returns the backtick-quoted regex strings inside
// the `unsafe_patterns := [ ... ]` block of a rego file in this package dir.
func extractRegoUnsafePatterns(t *testing.T, file string) []string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}
	src := string(data)
	// Newline-anchored so it does not also match `newline_unsafe_patterns := [`.
	start := strings.Index(src, "\nunsafe_patterns := [")
	if start < 0 {
		t.Fatalf("%s: no unsafe_patterns block found", file)
	}
	rest := src[start:]
	// The closing bracket sits on its own line; the `]` characters inside the
	// patterns (e.g. `[^}]`) are mid-line, so match a newline-anchored bracket.
	end := strings.Index(rest, "\n]")
	if end < 0 {
		t.Fatalf("%s: unterminated unsafe_patterns block", file)
	}
	var out []string
	for _, m := range regexp.MustCompile("`([^`]*)`").FindAllStringSubmatch(rest[:end], -1) {
		out = append(out, m[1])
	}
	return out
}

// TestIssue105_ContainerHardcodedCredentials flags
// jobs.<name>.container.credentials.password literals. Template
// expressions (${{ secrets.X }}) pass through; missing credentials
// block is a no-op. Exercises the production ScanGitHubWorkflowsWithProgress
// collector so the test covers the full extraction path.
func TestIssue105_ContainerHardcodedCredentials(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_literal.yml", []string{"violation_literal/build"}},
		{"clean_secret_ref.yml", nil},
		{"clean_no_credentials.yml", nil},
	}

	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			tmp := t.TempDir()
			wfDir := filepath.Join(tmp, ".github", "workflows")
			if err := os.MkdirAll(wfDir, 0o755); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join("testdata", "ISSUE-704", "github", tc.fixture)
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if err := os.WriteFile(filepath.Join(wfDir, tc.fixture), data, 0o644); err != nil {
				t.Fatal(err)
			}
			pipeline, _, err := githubpkg.ScanGitHubWorkflowsWithProgress("owner/repo", "main", tmp, "", false, true, nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			hits := make([]string, 0)
			for _, f := range findings {
				if f.Code != "ISSUE-704" {
					continue
				}
				hits = append(hits, f.Job)
			}
			sort.Strings(hits)
			expected := append([]string(nil), tc.expectedHits...)
			sort.Strings(expected)
			if !stringSlicesEqual(hits, expected) {
				t.Fatalf("%s: expected %v, got %v", tc.fixture, expected, hits)
			}
		})
	}
}

// TestIssue104_ActionUnpinned flags third-party GitHub Actions
// references that use mutable refs (tags, branches) instead of
// commit SHAs. Exercises the opt-in config, trusted-owners
// exemption, and SHA/local exemptions.
func TestIssue104_ActionUnpinned(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	dir := filepath.Join("testdata", "ISSUE-701", "github")
	cases := []struct {
		fixture   string
		cfg       map[string]any
		wantCount int
	}{
		{"violation_tag_ref.yml", map[string]any{"actionsMustBePinnedByCommitSha": map[string]any{}}, 3},
		{"clean_sha_pinned.yml", map[string]any{"actionsMustBePinnedByCommitSha": map[string]any{}}, 0},
		// SHAs are case-insensitive in git/the API: an uppercase pin is
		// still immutable and must not be reported as a mutable ref.
		{"clean_sha_pinned_uppercase.yml", map[string]any{"actionsMustBePinnedByCommitSha": map[string]any{}}, 0},
		{"trusted_owner_tag.yml", map[string]any{"actionsMustBePinnedByCommitSha": map[string]any{"trustedOwners": []any{"actions", "github"}}}, 1},
		{"violation_tag_ref.yml", nil, 0},
		// Regression: reusable workflows called via job-level `uses:`
		// were ignored before. The fixture has three jobs; only the
		// third-party @main job should fire, trusted-owner @main and
		// SHA-pinned must stay silent.
		{"violation_reusable_workflow_mutable.yml", map[string]any{"actionsMustBePinnedByCommitSha": map[string]any{"trustedOwners": []any{"actions", "github"}}}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(dir, tc.fixture))
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			pipeline := parseGitHubActions(t, data)
			findings, err := evaluateStrict(engine, context.Background(), pipeline, tc.cfg)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			hits := 0
			for _, f := range findings {
				if f.Code == "ISSUE-701" {
					hits++
				}
			}
			if hits != tc.wantCount {
				t.Fatalf("%s cfg=%v: expected %d ISSUE-701, got %d", tc.fixture, tc.cfg, tc.wantCount, hits)
			}
		})
	}
}

// TestIssue210_BotConditions flags workflows that gate behaviour on
// spoofable identity fields (github.actor, sender.login, etc.).
// Branch/ref conditions stay silent.
func TestIssue210_BotConditions(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_actor_dependabot.yml", []string{"violation_actor_dependabot/merge"}},
		{"violation_sender_login.yml", []string{"violation_sender_login/label"}},
		{"clean_branch_condition.yml", nil},
	}

	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			tmp := t.TempDir()
			wfDir := filepath.Join(tmp, ".github", "workflows")
			if err := os.MkdirAll(wfDir, 0o755); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join("testdata", "ISSUE-210", "github", tc.fixture)
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if err := os.WriteFile(filepath.Join(wfDir, tc.fixture), data, 0o644); err != nil {
				t.Fatal(err)
			}
			pipeline, _, err := githubpkg.ScanGitHubWorkflowsWithProgress("owner/repo", "main", tmp, "", false, true, nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			hits := make([]string, 0)
			for _, f := range findings {
				if f.Code != "ISSUE-210" {
					continue
				}
				hits = append(hits, f.Job)
			}
			sort.Strings(hits)
			expected := append([]string(nil), tc.expectedHits...)
			sort.Strings(expected)
			if !stringSlicesEqual(hits, expected) {
				t.Fatalf("%s: expected %v, got %v", tc.fixture, expected, hits)
			}
		})
	}
}

// TestIssue303_UnredactedSecrets flags workflows that deserialise a
// secret via fromJSON and project one of its fields — the fresh
// string bypasses GitHub's log redaction.
func TestIssue303_UnredactedSecrets(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_env.yml", []string{"violation_env/deploy"}},
		{"violation_run.yml", []string{"violation_run/notify"}},
		{"clean_scoped.yml", nil},
	}

	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			tmp := t.TempDir()
			wfDir := filepath.Join(tmp, ".github", "workflows")
			if err := os.MkdirAll(wfDir, 0o755); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join("testdata", "ISSUE-303", "github", tc.fixture)
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if err := os.WriteFile(filepath.Join(wfDir, tc.fixture), data, 0o644); err != nil {
				t.Fatal(err)
			}
			pipeline, _, err := githubpkg.ScanGitHubWorkflowsWithProgress("owner/repo", "main", tmp, "", false, true, nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			hits := make([]string, 0)
			for _, f := range findings {
				if f.Code != "ISSUE-303" {
					continue
				}
				hits = append(hits, f.Job)
			}
			sort.Strings(hits)
			expected := append([]string(nil), tc.expectedHits...)
			sort.Strings(expected)
			if !stringSlicesEqual(hits, expected) {
				t.Fatalf("%s: expected %v, got %v", tc.fixture, expected, hits)
			}
		})
	}
}

// TestIssue601_SecurityPolicyProject flags a GitLab project that does not link
// the expected security policy project. Singleton. Abstains when the linkage
// could not be read (known=false) or was not collected.
func TestIssue601_SecurityPolicyProject(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	only601 := func(p *ir.NormalizedPipeline, cfg map[string]any) []opaengine.Finding {
		t.Helper()
		findings, err := evaluateStrict(engine, context.Background(), p, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		var out []opaengine.Finding
		for _, f := range findings {
			if f.Code == "ISSUE-601" {
				out = append(out, f)
			}
		}
		return out
	}
	count601 := func(p *ir.NormalizedPipeline, cfg map[string]any) int {
		return len(only601(p, cfg))
	}
	// oneMessage601 is for the mismatch cases, whose _linked_subject branch is
	// only observable in the rendered sentence (PR #484 review, test coverage).
	oneMessage601 := func(p *ir.NormalizedPipeline, cfg map[string]any) string {
		t.Helper()
		found := only601(p, cfg)
		if len(found) != 1 {
			t.Fatalf("expected exactly 1 ISSUE-601 finding, got %d", len(found))
		}
		return found[0].Message
	}
	gl := func(sp *ir.SecurityPolicyProjectState) *ir.NormalizedPipeline {
		return &ir.NormalizedPipeline{Provider: ir.ProviderGitLab, SecurityPolicyProject: sp}
	}
	anyLinkage := map[string]any{"projectMustHaveSecurityPolicySource": map[string]any{}}
	expect9 := map[string]any{"projectMustHaveSecurityPolicySource": map[string]any{"expectedProjectId": 9}}

	// Require-any: nothing linked -> fires; something linked -> passes.
	if got := count601(gl(&ir.SecurityPolicyProjectState{Known: true, LinkedProjectID: 0}), anyLinkage); got != 1 {
		t.Fatalf("require-any, nothing linked: expected 1 ISSUE-601, got %d", got)
	}
	if got := count601(gl(&ir.SecurityPolicyProjectState{Known: true, LinkedProjectID: 5, LinkedProjectPath: "grp/pol"}), anyLinkage); got != 0 {
		t.Fatalf("require-any, a project linked: expected 0 ISSUE-601, got %d", got)
	}

	// Expected id: wrong linked -> fires; matching -> passes. The linkage here
	// carries no path, so the sentence names the id alone: the path-present
	// branch of _linked_subject would render an empty pair of backquotes.
	if got := oneMessage601(gl(&ir.SecurityPolicyProjectState{Known: true, LinkedProjectID: 5}), expect9); !strings.Contains(got, "(id `5`) is not the expected one (expected id `9`)") {
		t.Errorf("an id-only linkage must name the id alone, with no empty path token: %q", got)
	}
	if got := count601(gl(&ir.SecurityPolicyProjectState{Known: true, LinkedProjectID: 9}), expect9); got != 0 {
		t.Fatalf("expected id 9, linked 9: expected 0 ISSUE-601, got %d", got)
	}

	// Expectation set and nothing linked at all: _mismatch_msg's other form,
	// which no fixture reached before this round. It must name what was
	// expected without inventing a linked project to compare it against.
	if got := oneMessage601(gl(&ir.SecurityPolicyProjectState{Known: true, LinkedProjectID: 0}), expect9); got != "No GitLab security policy project is linked (expected id `9`)." {
		t.Errorf("an unlinked project under an id expectation must name the expectation alone: %q", got)
	}

	// Path mode: expectedProjectPath, compared case-insensitively.
	expectPath := map[string]any{"projectMustHaveSecurityPolicySource": map[string]any{"expectedProjectPath": "Grp/Policies"}}
	if got := count601(gl(&ir.SecurityPolicyProjectState{Known: true, LinkedProjectID: 5, LinkedProjectPath: "grp/policies"}), expectPath); got != 0 {
		t.Fatalf("path mode, case-insensitive match: expected 0 ISSUE-601, got %d", got)
	}
	// The path-present branch: both the id and the path are named, each quoted.
	if got := oneMessage601(gl(&ir.SecurityPolicyProjectState{Known: true, LinkedProjectID: 5, LinkedProjectPath: "grp/other"}), expectPath); !strings.Contains(got, "(id `5`, path `grp/other`)") {
		t.Errorf("a linkage with a path must name both, each backquoted: %q", got)
	}

	// Precedence: when both id and path are set, the id is authoritative — a
	// matching id passes even if the path would mismatch.
	both := map[string]any{"projectMustHaveSecurityPolicySource": map[string]any{"expectedProjectId": 9, "expectedProjectPath": "grp/other"}}
	if got := count601(gl(&ir.SecurityPolicyProjectState{Known: true, LinkedProjectID: 9, LinkedProjectPath: "grp/policies"}), both); got != 0 {
		t.Fatalf("id precedence: matching id must pass despite path mismatch, got %d ISSUE-601", got)
	}

	// Abstain: linkage not read authoritatively (known=false) -> no finding even
	// with an expectation, and no projection at all -> no finding.
	if got := count601(gl(&ir.SecurityPolicyProjectState{Known: false}), expect9); got != 0 {
		t.Fatalf("known=false must abstain (not-evaluable), got %d ISSUE-601", got)
	}
	if got := count601(gl(nil), expect9); got != 0 {
		t.Fatalf("no security-policy projection must abstain, got %d ISSUE-601", got)
	}
}

// TestIssue423_InvalidWorkflow flags a GitHub workflow file this scan
// fetched but could not parse. One finding per entry of
// pipeline.InvalidWorkflows, keyed on the file (#517).
func TestIssue423_InvalidWorkflow(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	only423 := func(p *ir.NormalizedPipeline) []opaengine.Finding {
		t.Helper()
		findings, err := evaluateStrict(engine, context.Background(), p, nil)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		var out []opaengine.Finding
		for _, f := range findings {
			if f.Code == "ISSUE-423" {
				out = append(out, f)
			}
		}
		return out
	}

	t.Run("two invalid workflows, two findings", func(t *testing.T) {
		p := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			InvalidWorkflows: []ir.InvalidWorkflow{
				{Path: ".github/workflows/anchor-aliases.yml", Error: "yaml: unknown anchor 'checkout_with' referenced"},
				{Path: ".github/workflows/duplicate-key.yml", Error: "yaml: line 4: mapping key \"on\" already defined"},
			},
		}
		findings := only423(p)
		if len(findings) != 2 {
			t.Fatalf("expected 2 findings, got %d: %+v", len(findings), findings)
		}
		byFile := map[string]opaengine.Finding{}
		for _, f := range findings {
			byFile[f.File] = f
		}
		f, ok := byFile[".github/workflows/anchor-aliases.yml"]
		if !ok {
			t.Fatalf("expected a finding for anchor-aliases.yml, got %+v", findings)
		}
		wantMessage := `workflow file ".github/workflows/anchor-aliases.yml" could not be parsed as a workflow: yaml: unknown anchor 'checkout_with' referenced`
		if f.Message != wantMessage {
			t.Errorf("message = %q, want %q", f.Message, wantMessage)
		}
		if f.Severity != "low" {
			t.Errorf("severity = %q, want %q", f.Severity, "low")
		}
	})

	// Two invalid files must identify as two distinct issues, not one: the
	// {file} declaration (finding/identity/declarations.go) keys ISSUE-423
	// on the file, so their fingerprints must differ even though every
	// other field (code, severity) is the same.
	t.Run("two invalid workflows, distinct fingerprints", func(t *testing.T) {
		p := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			InvalidWorkflows: []ir.InvalidWorkflow{
				{Path: ".github/workflows/anchor-aliases.yml", Error: "yaml: unknown anchor 'checkout_with' referenced"},
				{Path: ".github/workflows/duplicate-key.yml", Error: "yaml: line 4: mapping key \"on\" already defined"},
			},
		}
		findings := only423(p)
		if len(findings) != 2 {
			t.Fatalf("expected 2 findings, got %d: %+v", len(findings), findings)
		}
		fp0, ok0 := findings[0].Identity()
		fp1, ok1 := findings[1].Identity()
		if !ok0 || !ok1 {
			t.Fatalf("expected both findings to carry an identity, got ok0=%v ok1=%v", ok0, ok1)
		}
		if identity.Fingerprint(findings[0].IdentityInput()) == identity.Fingerprint(findings[1].IdentityInput()) {
			t.Fatalf("expected distinct fingerprints for two different files, got the same for both: %+v / %+v", fp0, fp1)
		}
	})

	t.Run("no invalid workflows, no findings", func(t *testing.T) {
		p := &ir.NormalizedPipeline{Provider: ir.ProviderGitHub}
		if got := len(only423(p)); got != 0 {
			t.Fatalf("expected no findings, got %d", got)
		}
	})

	t.Run("gitlab provider never fires", func(t *testing.T) {
		p := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitLab,
			InvalidWorkflows: []ir.InvalidWorkflow{
				{Path: ".github/workflows/anchor-aliases.yml", Error: "yaml: unknown anchor 'checkout_with' referenced"},
			},
		}
		if got := len(only423(p)); got != 0 {
			t.Fatalf("expected no findings on gitlab, got %d", got)
		}
	})
}

// TestIssue422_AnonymousDefinition flags workflow files without a
// top-level `name:`. One finding per file (not per job). Renumbered from
// ISSUE-601 when the security-policy control took 601 (#417).
func TestIssue422_AnonymousDefinition(t *testing.T) {
	cases := []struct {
		fixture   string
		wantCount int
	}{
		{"violation_unnamed.yml", 1},
		{"clean_named.yml", 0},
	}

	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			tmp := t.TempDir()
			wfDir := filepath.Join(tmp, ".github", "workflows")
			if err := os.MkdirAll(wfDir, 0o755); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join("testdata", "ISSUE-422", "github", tc.fixture)
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if err := os.WriteFile(filepath.Join(wfDir, tc.fixture), data, 0o644); err != nil {
				t.Fatal(err)
			}
			pipeline, _, err := githubpkg.ScanGitHubWorkflowsWithProgress("owner/repo", "main", tmp, "", false, true, nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			hits := 0
			for _, f := range findings {
				if f.Code == "ISSUE-422" {
					hits++
				}
			}
			if hits != tc.wantCount {
				t.Fatalf("%s: expected %d, got %d", tc.fixture, tc.wantCount, hits)
			}
		})
	}
}

// TestIssue422_MissingConcurrency flags workflow files with no
// concurrency block at either workflow or job level.
func TestIssue422_MissingConcurrency(t *testing.T) {
	cases := []struct {
		fixture   string
		wantCount int
	}{
		{"violation_no_concurrency.yml", 1},
		{"clean_workflow_concurrency.yml", 0},
		{"clean_job_concurrency.yml", 0},
	}

	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			tmp := t.TempDir()
			wfDir := filepath.Join(tmp, ".github", "workflows")
			if err := os.MkdirAll(wfDir, 0o755); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join("testdata", "ISSUE-418", "github", tc.fixture)
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if err := os.WriteFile(filepath.Join(wfDir, tc.fixture), data, 0o644); err != nil {
				t.Fatal(err)
			}
			pipeline, _, err := githubpkg.ScanGitHubWorkflowsWithProgress("owner/repo", "main", tmp, "", false, true, nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			hits := 0
			for _, f := range findings {
				if f.Code == "ISSUE-418" {
					hits++
				}
			}
			if hits != tc.wantCount {
				t.Fatalf("%s: expected %d, got %d", tc.fixture, tc.wantCount, hits)
			}
		})
	}
}

// TestIssue211_UnsoundCondition flags tautology / contradiction
// patterns inside `if:` expressions.
func TestIssue211_UnsoundCondition(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_tautology.yml", []string{"violation_tautology/deploy"}},
		{"violation_contradiction.yml", []string{"violation_contradiction/build"}},
		{"clean_normal_check.yml", nil},
	}
	runGitHubFixtureCases(t, "ISSUE-211", cases)
}

// TestIssue212_UnsoundContains flags inverted contains() calls.
func TestIssue212_UnsoundContains(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_inverted.yml", []string{"violation_inverted/deploy"}},
		{"clean_correct_order.yml", nil},
		{"clean_fromJSON_set.yml", nil},
	}
	runGitHubFixtureCases(t, "ISSUE-212", cases)
}

// runGitHubFixtureCases drives a list of (fixture, expected jobs)
// cases through ScanGitHubWorkflowsWithProgress + the embedded policies, then
// asserts the set of job names hit by the given issue code matches.
func runGitHubFixtureCases(t *testing.T, code string, cases []struct {
	fixture      string
	expectedHits []string
},
) {
	t.Helper()
	runGitHubFixtureCasesWithConfig(t, code, cases, nil)
}

// runGitHubFixtureCasesWithConfig is the same as runGitHubFixtureCases but
// passes a control config map (input.config.*) to the engine. Used when a
// fixture's expected behaviour depends on trustedUrls or similar fields.
func runGitHubFixtureCasesWithConfig(t *testing.T, code string, cases []struct {
	fixture      string
	expectedHits []string
}, cfg map[string]any,
) {
	t.Helper()
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			tmp := t.TempDir()
			wfDir := filepath.Join(tmp, ".github", "workflows")
			if err := os.MkdirAll(wfDir, 0o755); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join("testdata", code, "github", tc.fixture)
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if err := os.WriteFile(filepath.Join(wfDir, tc.fixture), data, 0o644); err != nil {
				t.Fatal(err)
			}
			pipeline, _, err := githubpkg.ScanGitHubWorkflowsWithProgress("owner/repo", "main", tmp, "", false, true, nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			hits := make([]string, 0)
			for _, f := range findings {
				if f.Code != code {
					continue
				}
				hits = append(hits, f.Job)
			}
			sort.Strings(hits)
			expected := append([]string(nil), tc.expectedHits...)
			sort.Strings(expected)
			if !stringSlicesEqual(hits, expected) {
				t.Fatalf("%s: expected %v, got %v", tc.fixture, expected, hits)
			}
		})
	}
}

// TestIssue603_WorkflowMisfeature flags upload-artifact of the
// whole checkout directory (leaks .git/).
func TestIssue603_WorkflowMisfeature(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_dot.yml", []string{"violation_dot/build"}},
		{"violation_workspace.yml", []string{"violation_workspace/build"}},
		{"clean_scoped_path.yml", nil},
	}
	runGitHubFixtureCases(t, "ISSUE-419", cases)
}

// TestIssue604_WorkflowObfuscation flags zero-width / bidi Unicode
// inside scripts, env, or action with: inputs.
func TestIssue604_WorkflowObfuscation(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_zero_width.yml", []string{"violation_zero_width/deploy"}},
		{"clean.yml", nil},
	}
	runGitHubFixtureCases(t, "ISSUE-420", cases)
}

// TestIssue605_UseTrustedPublishing flags publish steps that carry a
// static token rather than OIDC.
func TestIssue605_UseTrustedPublishing(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_pypi_static.yml", []string{"violation_pypi_static/publish"}},
		{"clean_oidc.yml", nil},
	}
	runGitHubFixtureCases(t, "ISSUE-421", cases)
}

// TestIssue606_DependabotInsecureExec flags a dependabot.yml that
// re-enables insecure-external-code-execution on an ecosystem.
func TestIssue606_DependabotInsecureExec(t *testing.T) {
	type tc struct {
		fixture   string
		wantCount int
	}
	cases := []tc{
		{"violation_allow.yml", 1},
		{"clean.yml", 0},
	}
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	for _, c := range cases {
		t.Run(c.fixture, func(t *testing.T) {
			tmp := t.TempDir()
			ghDir := filepath.Join(tmp, ".github")
			if err := os.MkdirAll(filepath.Join(tmp, ".github", "workflows"), 0o755); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join("testdata", "ISSUE-901", "github", c.fixture)
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if err := os.WriteFile(filepath.Join(ghDir, "dependabot.yml"), data, 0o644); err != nil {
				t.Fatal(err)
			}
			// Minimal workflow to give the scanner something to look at.
			minimal := []byte("name: x\non: [push]\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo x\n")
			if err := os.WriteFile(filepath.Join(tmp, ".github", "workflows", "w.yml"), minimal, 0o644); err != nil {
				t.Fatal(err)
			}
			pipeline, _, err := githubpkg.ScanGitHubWorkflowsWithProgress("owner/repo", "main", tmp, "", false, true, nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			hits := 0
			for _, f := range findings {
				if f.Code == "ISSUE-901" {
					hits++
				}
			}
			if hits != c.wantCount {
				t.Fatalf("%s: expected %d, got %d", c.fixture, c.wantCount, hits)
			}
		})
	}
}

// TestIssue304_UndocumentedPermissions flags jobs that run with no
// explicit permissions: block at either level.
func TestIssue304_UndocumentedPermissions(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_no_perms.yml", []string{"violation_no_perms/build"}},
		{"clean_workflow_perms.yml", nil},
		{"clean_job_perms.yml", nil},
	}
	runGitHubFixtureCases(t, "ISSUE-801", cases)
}

// TestIssue305_SecretsOutsideEnv flags deploy/publish jobs that use
// secrets without an environment: gate. Plain CI jobs reading a
// secret stay silent.
func TestIssue305_SecretsOutsideEnv(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_release.yml", []string{"violation_release/publish"}},
		{"clean_with_env.yml", nil},
		{"clean_ci_with_secret.yml", nil},
	}
	runGitHubFixtureCases(t, "ISSUE-305", cases)
}

// TestIssue607_DependabotMissingCooldown flags dependabot ecosystems
// with no cooldown window.
func TestIssue607_DependabotMissingCooldown(t *testing.T) {
	type tc struct {
		fixture   string
		wantCount int
	}
	cases := []tc{
		{"violation_no_cooldown.yml", 2},
		{"clean_with_cooldown.yml", 0},
	}
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	for _, c := range cases {
		t.Run(c.fixture, func(t *testing.T) {
			tmp := t.TempDir()
			if err := os.MkdirAll(filepath.Join(tmp, ".github", "workflows"), 0o755); err != nil {
				t.Fatal(err)
			}
			src := filepath.Join("testdata", "ISSUE-902", "github", c.fixture)
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if err := os.WriteFile(filepath.Join(tmp, ".github", "dependabot.yml"), data, 0o644); err != nil {
				t.Fatal(err)
			}
			minimal := []byte("name: x\non: [push]\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo x\n")
			if err := os.WriteFile(filepath.Join(tmp, ".github", "workflows", "w.yml"), minimal, 0o644); err != nil {
				t.Fatal(err)
			}
			pipeline, _, err := githubpkg.ScanGitHubWorkflowsWithProgress("owner/repo", "main", tmp, "", false, true, nil)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			hits := 0
			for _, f := range findings {
				if f.Code == "ISSUE-902" {
					hits++
				}
			}
			if hits != c.wantCount {
				t.Fatalf("%s: expected %d, got %d", c.fixture, c.wantCount, hits)
			}
		})
	}
}

// TestIssue306_GitHubAppSkipRevoke flags app-token minting with
// skip-token-revoke: true.
func TestIssue306_GitHubAppSkipRevoke(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_skip_revoke.yml", []string{"violation_skip_revoke/release"}},
		{"clean_default.yml", nil},
	}
	runGitHubFixtureCases(t, "ISSUE-306", cases)
}

// TestIssue415_PullRequestTargetWithHeadCheckout flags the tj-actions
// pattern: pull_request_target + checkout of the PR head SHA/ref.
func TestIssue415_PullRequestTargetWithHeadCheckout(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_head_sha.yml", []string{"violation_head_sha/preview"}},
		{"violation_head_ref.yml", []string{"violation_head_ref/preview"}},
		{"violation_job_output.yml", []string{"violation_job_output/preview"}},
		{"violation_job_output_env.yml", []string{"violation_job_output_env/preview"}},
		{"clean_job_output_base_sha.yml", nil},
		{"downgraded_job_output_source_guard.yml", []string{"downgraded_job_output_source_guard/preview"}},
		{"clean_no_ref.yml", nil},
		{"clean_pull_request.yml", nil},
		{"downgraded_fork_guard.yml", []string{"downgraded_fork_guard/preview"}},
	}
	runGitHubFixtureCases(t, "ISSUE-804", cases)
}

// TestIssue804_ForkGuardDowngradesNeverSuppresses pins that a job whose
// `if:` restricts it to same-repository pull requests still carries its
// head-checkout finding, marked forkGuard: the guard is read off the
// condition's text, a downgrade (control.markGatedFindings prices it Low
// with the gate note), never a proof strong enough to drop the finding.
func TestIssue804_ForkGuardDowngradesNeverSuppresses(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	const guard = "github.event.pull_request.head.repo.full_name == github.repository"
	checkout := ir.Action{Uses: "actions/checkout@v4", With: map[string]any{"ref": "${{ github.event.pull_request.head.sha }}"}}
	guardedCheckout := checkout
	guardedCheckout.If = guard
	headSource := func(conditions ...string) ir.RefSource {
		return ir.RefSource{Ref: "github.event.pull_request.head.sha", Conditions: conditions}
	}
	viaOutput := func(sources ...ir.RefSource) ir.Job {
		return ir.Job{Name: "preview", Triggers: []string{"pull_request_target"}, Uses: []ir.Action{{
			Uses: "actions/checkout@v4", With: map[string]any{"ref": "${{ needs.ctx.outputs.sha }}"}, RefSources: sources,
		}}}
	}
	cases := []struct {
		name    string
		job     ir.Job
		guarded bool
	}{
		// The job-level if: gates every step, the checkout included.
		{"job level if", ir.Job{Name: "preview", Triggers: []string{"pull_request_target"}, If: guard, Conditions: []string{guard}, Uses: []ir.Action{checkout}}, true},
		// The checkout step's own if: gates the checkout.
		{"checkout step if", ir.Job{Name: "preview", Triggers: []string{"pull_request_target"}, Conditions: []string{guard}, Uses: []ir.Action{guardedCheckout}}, true},
		// A guard on another step (a deploy after the build) gates nothing
		// the checkout runs: the fork code already executed unguarded.
		{"unrelated step if", ir.Job{Name: "preview", Triggers: []string{"pull_request_target"}, Conditions: []string{guard}, Uses: []ir.Action{checkout}}, false},
		{"no guard", ir.Job{Name: "preview", Triggers: []string{"pull_request_target"}, Uses: []ir.Action{checkout}}, false},
		// A ref read from an output (#747): the guard counts where the
		// output is set, when every PR head the ref can hold is under one.
		{"guarded source", viaOutput(headSource(guard)), true},
		{"one source of two guarded", viaOutput(headSource(guard), headSource()), false},
		{"unguarded source", viaOutput(headSource()), false},
	}
	for _, c := range cases {
		findings, err := evaluateStrict(engine, context.Background(), &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Jobs: []ir.Job{c.job}}, nil)
		if err != nil {
			t.Fatalf("%s: evaluate: %v", c.name, err)
		}
		var hit *opaengine.Finding
		for i := range findings {
			if findings[i].Code == "ISSUE-804" {
				hit = &findings[i]
			}
		}
		if hit == nil {
			t.Fatalf("%s: no ISSUE-804 finding", c.name)
		}
		if got, _ := hit.Data["forkGuard"].(bool); got != c.guarded {
			t.Errorf("%s: forkGuard = %v, want %v (Data=%+v)", c.name, hit.Data["forkGuard"], c.guarded, hit.Data)
		}
	}
}

// TestIssue215_TemplateInjectionVars flags scripts that expand
// `vars.*`, `inputs.*` or the legacy `github.event.inputs.*` directly
// into a shell command, under any trigger; the env-binding pattern
// stays silent.
func TestIssue215_TemplateInjectionVars(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_vars_docker_login.yml", []string{"violation_vars_docker_login/login"}},
		{"violation_inputs_reusable.yml", []string{"violation_inputs_reusable/run"}},
		{"violation_github_event_inputs_reusable.yml", []string{"violation_github_event_inputs_reusable/run"}},
		// Dispatch-only fires too: `${{ inputs.x }}` on the same line
		// would, so exempting the legacy spelling would give one value
		// two verdicts.
		{"violation_github_event_inputs_dispatch.yml", []string{"violation_github_event_inputs_dispatch/run"}},
		{"clean_env_binding.yml", nil},
	}
	runGitHubFixtureCases(t, "ISSUE-215", cases)
}

// TestIssue308_SecretsDynamicIndex flags secrets[expr] with a
// non-literal index; literal quoted forms (secrets.NAME,
// secrets['NAME']) stay silent.
func TestIssue308_SecretsDynamicIndex(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_secrets_env_index.yml", []string{"violation_secrets_env_index/e2e"}},
		{"clean_literal_quoted.yml", nil},
	}
	runGitHubFixtureCases(t, "ISSUE-308", cases)
}

// TestIssue113_RefConfusion drives a hand-built IR because the
// API metadata feeding ref-confusion is not exercised by the unit-
// test harness (PLUMBER_DISABLE_GITHUB_API is set in TestMain).
// The test checks that the policy fires exactly when RefIsAmbiguous
// is true on an Action.
// TestIssue402_RefConfusion flags action refs whose symbolic name
// resolves upstream as BOTH a tag and a branch (the collector sets
// metadata.RefIsAmbiguous). The rule fires only on a positive
// double-hit; an unambiguous ref and a ref with no metadata at all
// both stay silent — fail-safe, so a degraded API probe never invents
// a finding.
func TestIssue402_RefConfusion(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	ambiguous := &ir.ActionMetadata{RefKind: "tag", RefExists: true, RefIsAmbiguous: true, RefBranchDiffers: true}

	cases := []struct {
		name       string
		action     ir.Action
		wantHits   int
		wantLocked bool
	}{
		{
			name:     "ambiguous tag+branch flagged",
			action:   ir.Action{Uses: "owner/repo@v1", Metadata: ambiguous},
			wantHits: 1,
		},
		{
			name:     "unambiguous tag silent",
			action:   ir.Action{Uses: "actions/checkout@v4", Metadata: &ir.ActionMetadata{RefKind: "tag", RefExists: true}},
			wantHits: 0,
		},
		{
			name:       "locked by the workflow lockfile",
			action:     ir.Action{Uses: "owner/repo@v1", LockedByLockfile: true, Metadata: ambiguous},
			wantHits:   1,
			wantLocked: true,
		},
		{
			name:     "locked, tag and branch on the same commit keeps its finding",
			action:   ir.Action{Uses: "owner/repo@v1", LockedByLockfile: true, Metadata: &ir.ActionMetadata{RefKind: "tag", RefExists: true, RefIsAmbiguous: true}},
			wantHits: 1,
		},
		{
			name:     "locked but pulled in by a composite action keeps its finding",
			action:   ir.Action{Uses: "owner/repo@v1", LockedByLockfile: true, Via: []string{"o/composite@v2"}, Metadata: ambiguous},
			wantHits: 1,
		},
		{
			name:     "missing metadata abstains",
			action:   ir.Action{Uses: "owner/repo@v2"},
			wantHits: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pipeline := &ir.NormalizedPipeline{
				Provider: ir.ProviderGitHub,
				Jobs:     []ir.Job{{Name: "build", Uses: []ir.Action{tc.action}}},
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			hits := 0
			for _, f := range findings {
				if f.Code != "ISSUE-402" {
					continue
				}
				hits++
				locked := f.Data["occurrenceSeverity"] == "low" && strings.Contains(f.Message, "the job does not start")
				if locked != tc.wantLocked {
					t.Errorf("locked = %v, want %v: %v, %q", locked, tc.wantLocked, f.Data, f.Message)
				}
			}
			if hits != tc.wantHits {
				t.Fatalf("%s: expected %d ISSUE-402 finding(s), got %d", tc.name, tc.wantHits, hits)
			}
		})
	}
}

// TestIssue707_ImpostorCommit flags a 40-hex SHA pin whose commit the
// upstream API DEFINITIVELY reports as absent (metadata.refKnownAbsent).
// A SHA that resolves, a SHA that merely could-not-be-verified (private,
// rate-limited, network error — refKnownAbsent stays false), a non-SHA
// ref, and missing metadata all stay silent.
func TestIssue707_ImpostorCommit(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	const deadSHA = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef" // 40 hex, does not exist

	cases := []struct {
		name     string
		action   ir.Action
		wantHits int
	}{
		{
			name:     "SHA confirmed absent flagged",
			action:   ir.Action{Uses: "actions/checkout@" + deadSHA, Metadata: &ir.ActionMetadata{RefKnownAbsent: true}},
			wantHits: 1,
		},
		{
			// Git / the API resolve SHAs case-insensitively, so an
			// uppercase pin must not dodge the check.
			name:     "uppercase SHA confirmed absent flagged",
			action:   ir.Action{Uses: "actions/checkout@DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF", Metadata: &ir.ActionMetadata{RefKnownAbsent: true}},
			wantHits: 1,
		},
		{
			name:     "SHA that resolves is silent",
			action:   ir.Action{Uses: "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683", Metadata: &ir.ActionMetadata{RefKind: "commit", RefExists: true}},
			wantHits: 0,
		},
		{
			name:     "SHA that could not be verified is silent",
			action:   ir.Action{Uses: "private-org/action@" + deadSHA, Metadata: &ir.ActionMetadata{}},
			wantHits: 0,
		},
		{
			// ISSUE-401: a 40-hex SHA naming an annotated tag OBJECT is
			// a fifth, distinct shape. The commits endpoint answers 422
			// for it, but git/tags resolves it, so the collector reports
			// it as an existing commit and this control must stay quiet.
			name: "SHA of an annotated tag object is silent",
			action: ir.Action{
				Uses: "pnpm/action-setup@7088e561eb65bb68695d245aa206f005ef30921d",
				Metadata: &ir.ActionMetadata{
					RefKind:      "commit",
					RefExists:    true,
					RefCommitSha: "a7487c7e89a18df4991f7f222e4898a00d66ddda",
				},
			},
			wantHits: 0,
		},
		{
			name:     "non-SHA tag ref is silent",
			action:   ir.Action{Uses: "owner/repo@v99", Metadata: &ir.ActionMetadata{RefKnownAbsent: true}},
			wantHits: 0,
		},
		{
			name:     "missing metadata abstains",
			action:   ir.Action{Uses: "owner/repo@" + deadSHA},
			wantHits: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pipeline := &ir.NormalizedPipeline{
				Provider: ir.ProviderGitHub,
				Jobs:     []ir.Job{{Name: "build", Uses: []ir.Action{tc.action}}},
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			hits := 0
			for _, f := range findings {
				if f.Code == "ISSUE-707" {
					hits++
				}
			}
			if hits != tc.wantHits {
				t.Fatalf("%s: expected %d ISSUE-707 finding(s), got %d", tc.name, tc.wantHits, hits)
			}
		})
	}
}

// TestIssue709_StaleActionRef locks the case-insensitive SHA handling
// in stale_action_ref.rego (_pinned_sha lowercases before matching AND
// returns the lowercased SHA). An uppercase pin that IS the latest
// release must not be reported as stale: without the lower(), the
// uppercase ref would never string-equal the API's lowercase
// latestReleaseSha and an up-to-date pin would fire a spurious
// ISSUE-709. (PR #332 review — case-insensitive SHA parity)
func TestIssue709_StaleActionRef(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	const latestSHA = "11bd71901bbe5b1630ceea73d27597364c9af683"

	cases := []struct {
		name     string
		action   ir.Action
		wantHits int
	}{
		{
			name: "uppercase pin at the latest release is not stale",
			action: ir.Action{
				Uses:     "actions/checkout@" + strings.ToUpper(latestSHA),
				Metadata: &ir.ActionMetadata{LatestReleaseSha: latestSHA, LatestTag: "v4"},
			},
			wantHits: 0,
		},
		{
			name: "pin behind the latest release is stale",
			action: ir.Action{
				Uses:     "actions/checkout@deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
				Metadata: &ir.ActionMetadata{LatestReleaseSha: latestSHA, LatestTag: "v4"},
			},
			wantHits: 1,
		},
		{
			name:     "missing metadata abstains",
			action:   ir.Action{Uses: "actions/checkout@" + latestSHA},
			wantHits: 0,
		},
		{
			// ISSUE-401: the pin names the annotated tag object of the
			// latest release. latestReleaseSha is the dereferenced
			// commit, so comparing the raw SHAs calls an up-to-date pin
			// stale.
			name: "pin naming the latest release's tag object is not stale",
			action: ir.Action{
				Uses: "actions/checkout@7088e561eb65bb68695d245aa206f005ef30921d",
				Metadata: &ir.ActionMetadata{
					RefKind:          "commit",
					RefExists:        true,
					RefCommitSha:     latestSHA,
					LatestReleaseSha: latestSHA,
					LatestTag:        "v4",
				},
			},
			wantHits: 0,
		},
		{
			name: "tag object pin behind the latest release is still stale",
			action: ir.Action{
				Uses: "actions/checkout@7088e561eb65bb68695d245aa206f005ef30921d",
				Metadata: &ir.ActionMetadata{
					RefKind:          "commit",
					RefExists:        true,
					RefCommitSha:     "a7487c7e89a18df4991f7f222e4898a00d66ddda",
					LatestReleaseSha: latestSHA,
					LatestTag:        "v4",
				},
			},
			wantHits: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pipeline := &ir.NormalizedPipeline{
				Provider: ir.ProviderGitHub,
				Jobs:     []ir.Job{{Name: "build", Uses: []ir.Action{tc.action}}},
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			hits := 0
			for _, f := range findings {
				if f.Code == "ISSUE-709" {
					hits++
				}
			}
			if hits != tc.wantHits {
				t.Fatalf("%s: expected %d ISSUE-709 finding(s), got %d", tc.name, tc.wantHits, hits)
			}
		})
	}
}

// TestIssue708_RefVersionMismatch locks the same case-insensitive SHA
// parity in ref_version_mismatch.rego: the rule lowercases the pinned
// ref before both the pattern match and the commentTagSha comparison,
// so an uppercase pin whose trailing comment names the right tag is
// not reported as a lying comment.
func TestIssue708_RefVersionMismatch(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	const taggedSHA = "11bd71901bbe5b1630ceea73d27597364c9af683"

	cases := []struct {
		name     string
		action   ir.Action
		wantHits int
	}{
		{
			name: "uppercase pin with a truthful comment is silent",
			action: ir.Action{
				Uses:     "actions/checkout@" + strings.ToUpper(taggedSHA),
				Comment:  "# v4.1.7",
				Metadata: &ir.ActionMetadata{CommentVersion: "4.1.7", CommentTagSha: taggedSHA},
			},
			wantHits: 0,
		},
		{
			name: "pin whose comment names a different tag's SHA is flagged",
			action: ir.Action{
				Uses:     "actions/checkout@deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
				Comment:  "# v4.1.7",
				Metadata: &ir.ActionMetadata{CommentVersion: "4.1.7", CommentTagSha: taggedSHA},
			},
			wantHits: 1,
		},
		{
			name:     "missing metadata abstains",
			action:   ir.Action{Uses: "actions/checkout@" + taggedSHA, Comment: "# v4.1.7"},
			wantHits: 0,
		},
		{
			// ISSUE-401: the pin names the annotated tag OBJECT for the
			// very version the comment claims. commentTagSha is the
			// dereferenced commit, so the raw SHAs differ while the
			// comment is telling the truth.
			name: "pin naming the comment tag's annotated tag object is silent",
			action: ir.Action{
				Uses:    "pnpm/action-setup@7088e561eb65bb68695d245aa206f005ef30921d",
				Comment: "# v4.1.0",
				Metadata: &ir.ActionMetadata{
					RefKind:        "commit",
					RefExists:      true,
					RefCommitSha:   "a7487c7e89a18df4991f7f222e4898a00d66ddda",
					CommentVersion: "4.1.0",
					CommentTagSha:  "a7487c7e89a18df4991f7f222e4898a00d66ddda",
				},
			},
			wantHits: 0,
		},
		{
			// The dereference must not become a blanket amnesty: a tag
			// object pin whose comment names a different release is
			// still a misleading comment.
			name: "tag object pin whose comment names another release is flagged",
			action: ir.Action{
				Uses:    "pnpm/action-setup@7088e561eb65bb68695d245aa206f005ef30921d",
				Comment: "# v3.0.0",
				Metadata: &ir.ActionMetadata{
					RefKind:        "commit",
					RefExists:      true,
					RefCommitSha:   "a7487c7e89a18df4991f7f222e4898a00d66ddda",
					CommentVersion: "3.0.0",
					CommentTagSha:  taggedSHA,
				},
			},
			wantHits: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pipeline := &ir.NormalizedPipeline{
				Provider: ir.ProviderGitHub,
				Jobs:     []ir.Job{{Name: "build", Uses: []ir.Action{tc.action}}},
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			hits := 0
			for _, f := range findings {
				if f.Code == "ISSUE-708" {
					hits++
				}
			}
			if hits != tc.wantHits {
				t.Fatalf("%s: expected %d ISSUE-708 finding(s), got %d", tc.name, tc.wantHits, hits)
			}
		})
	}
}

// TestIssue402_GitLabRefConfusion flags GitLab includes whose ref
// resolves upstream as both a tag and a branch (the collector sets
// Include.RefIsAmbiguous). Fires only on a positive double-hit; a clean
// tag pin and a SHA pin both stay silent — fail-safe, so a degraded
// probe never invents a finding.
func TestIssue402_GitLabRefConfusion(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	cases := []struct {
		name     string
		include  ir.Include
		wantHits int
	}{
		{
			name:     "ambiguous tag+branch flagged",
			include:  ir.Include{Kind: "component", Source: "gitlab.com/my-org/comp/tmpl", Ref: "v1", RefIsAmbiguous: true},
			wantHits: 1,
		},
		{
			name:     "clean tag pin silent",
			include:  ir.Include{Kind: "component", Source: "gitlab.com/my-org/comp/tmpl", Ref: "v3"},
			wantHits: 0,
		},
		{
			name:     "sha pin silent",
			include:  ir.Include{Kind: "project", Source: "my-group/templates", Ref: "e3262fdd0914fa823210cdb79a8c421e2cef79d8"},
			wantHits: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pipeline := &ir.NormalizedPipeline{
				Provider: ir.ProviderGitLab,
				Includes: []ir.Include{tc.include},
			}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			hits := 0
			for _, f := range findings {
				if f.Code == "ISSUE-402" {
					hits++
				}
			}
			if hits != tc.wantHits {
				t.Fatalf("%s: expected %d ISSUE-402 finding(s), got %d", tc.name, tc.wantHits, hits)
			}
		})
	}
}

// TestIssue114_KnownVulnerableAction stubs the Advisories slice
// directly on the IR so the test does not require GitHub API access.
// Covers the single-advisory positive, the no-advisory negative, the
// multi-advisory case (URL for each ID), and the missing-metadata
// negative (silent abstain, no false positive).
func TestIssue114_KnownVulnerableAction(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	t.Run("single advisory fires once with clickable URL", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			Jobs: []ir.Job{{
				Name: "build",
				Uses: []ir.Action{
					{Uses: "tj-actions/changed-files@v45", Line: 10, Name: "Get changed files", Metadata: &ir.ActionMetadata{RefKind: "tag", RefExists: true, Advisories: []string{"GHSA-mrrh-fwg8-r2c3"}}},
					{Uses: "actions/checkout@v4", Metadata: &ir.ActionMetadata{RefKind: "tag", RefExists: true}},
				},
			}},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		hits := 0
		for _, f := range findings {
			if f.Code != "ISSUE-703" {
				continue
			}
			hits++
			wantLink := "https://github.com/advisories/GHSA-mrrh-fwg8-r2c3"
			if !strings.Contains(f.Message, wantLink) {
				t.Fatalf("ISSUE-703 message missing advisory URL\n  got: %s\n  want substring: %s", f.Message, wantLink)
			}
			if step, ok := f.Data["step"].(string); !ok || step != "Get changed files" {
				t.Errorf("ISSUE-703 finding missing/wrong step field: %v", f.Data["step"])
			}
		}
		if hits != 1 {
			t.Fatalf("expected 1 ISSUE-703 finding, got %d", hits)
		}
	})

	// The severity of each advisory rides on the finding, for the path
	// assembly's advisory cap.
	t.Run("carries the advisory severities", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			Jobs: []ir.Job{{
				Name: "publish",
				Uses: []ir.Action{{Uses: "pypa/gh-action-pypi-publish@v1.12.4", Line: 10, Metadata: &ir.ActionMetadata{
					RefKind: "tag", RefExists: true, Advisories: []string{"GHSA-low1-aaaa-bbbb"},
					AdvisorySeverities: map[string]string{"GHSA-low1-aaaa-bbbb": "low"},
				}}},
			}},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		hits := 0
		for _, f := range findings {
			if f.Code != "ISSUE-703" {
				continue
			}
			hits++
			sevs, _ := f.Data["advisorySeverities"].(map[string]any)
			if sevs["GHSA-low1-aaaa-bbbb"] != "low" {
				t.Errorf("advisorySeverities = %v", f.Data["advisorySeverities"])
			}
		}
		if hits != 1 {
			t.Fatalf("expected 1 ISSUE-703 finding, got %d", hits)
		}
	})

	// Two advisories on one ref: each id keeps its own severity.
	t.Run("carries the severity of every advisory", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			Jobs: []ir.Job{{
				Name: "publish",
				Uses: []ir.Action{{Uses: "pypa/gh-action-pypi-publish@v1.12.4", Line: 10, Metadata: &ir.ActionMetadata{
					RefKind: "tag", RefExists: true, Advisories: []string{"GHSA-low1-aaaa-bbbb", "GHSA-med1-cccc-dddd"},
					AdvisorySeverities: map[string]string{"GHSA-low1-aaaa-bbbb": "low", "GHSA-med1-cccc-dddd": "medium"},
				}}},
			}},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		hits := 0
		for _, f := range findings {
			if f.Code != "ISSUE-703" {
				continue
			}
			hits++
			sevs, _ := f.Data["advisorySeverities"].(map[string]any)
			if len(sevs) != 2 || sevs["GHSA-low1-aaaa-bbbb"] != "low" || sevs["GHSA-med1-cccc-dddd"] != "medium" {
				t.Errorf("advisorySeverities = %v, want both ids rated", f.Data["advisorySeverities"])
			}
		}
		if hits != 1 {
			t.Fatalf("expected 1 ISSUE-703 finding, got %d", hits)
		}
	})

	t.Run("multi-advisory lists every GHSA URL", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			Jobs: []ir.Job{{
				Name: "build",
				Uses: []ir.Action{
					{Uses: "vendor/action@v1", Metadata: &ir.ActionMetadata{Advisories: []string{"GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"}}},
				},
			}},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		hits := 0
		for _, f := range findings {
			if f.Code != "ISSUE-703" {
				continue
			}
			hits++
			for _, want := range []string{
				"https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
				"https://github.com/advisories/GHSA-dddd-eeee-ffff",
			} {
				if !strings.Contains(f.Message, want) {
					t.Errorf("ISSUE-703 message missing %q\n  got: %s", want, f.Message)
				}
			}
		}
		if hits != 1 {
			t.Fatalf("expected 1 ISSUE-703 finding (one per affected action), got %d", hits)
		}
	})

	t.Run("missing metadata stays silent", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			Jobs: []ir.Job{{
				Name: "build",
				Uses: []ir.Action{
					{Uses: "vendor/action@v1"}, // no Metadata at all
				},
			}},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		for _, f := range findings {
			if f.Code == "ISSUE-703" {
				t.Fatalf("ISSUE-703 must abstain when metadata is missing; got %+v", f)
			}
		}
	})
}

// TestIssue714_MutableRemoteExec locks in the graduated mutable-remote-exec
// rule: the tier keys the code — exec→ISSUE-714 (high), obfuscated→ISSUE-715
// (critical), unverified→ISSUE-716 (low) — for both the consumer side
// (a used action) and the producer side (the scanned repo IS the action).
// The "data" tier and a missing signal stay silent.
func TestIssue714_MutableRemoteExec(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	codeHits := func(pipeline *ir.NormalizedPipeline, code string) (int, string) {
		findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		hits, msg := 0, ""
		for _, f := range findings {
			if f.Code == code {
				hits++
				msg = f.Message
			}
		}
		return hits, msg
	}

	consumer := func(tier, url string) *ir.NormalizedPipeline {
		return &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			Jobs: []ir.Job{{
				Name: "build",
				Uses: []ir.Action{{
					Uses:     "vendor/action@v1",
					Line:     10,
					Name:     "Fetch and run",
					Metadata: &ir.ActionMetadata{MutableRemoteExec: &ir.MutableRemoteExec{Tier: tier, URL: url}},
				}},
			}},
		}
	}
	producer := func(tier, url string) *ir.NormalizedPipeline {
		return &ir.NormalizedPipeline{
			Provider:              ir.ProviderGitHub,
			SelfActionMutableExec: &ir.MutableRemoteExec{Tier: tier, URL: url},
		}
	}

	t.Run("exec → ISSUE-714 high (consumer & producer)", func(t *testing.T) {
		u := "raw.githubusercontent.com/anchore/grype/main/install.sh"
		if h, msg := codeHits(consumer("exec", u), "ISSUE-714"); h != 1 || !strings.Contains(msg, u) {
			t.Fatalf("consumer exec: hits=%d msg=%q", h, msg)
		}
		if h, _ := codeHits(producer("exec", u), "ISSUE-714"); h != 1 {
			t.Fatalf("producer exec: want 1 ISSUE-714, got %d", h)
		}
	})

	t.Run("obfuscated → ISSUE-715 critical (consumer & producer)", func(t *testing.T) {
		if h, _ := codeHits(consumer("obfuscated", "base64 -d | sh"), "ISSUE-715"); h != 1 {
			t.Fatalf("consumer obfuscated: want 1 ISSUE-715, got %d", h)
		}
		// obfuscated must NOT also fire the high exec code
		if h, _ := codeHits(consumer("obfuscated", "x"), "ISSUE-714"); h != 0 {
			t.Fatalf("obfuscated must not fire ISSUE-714, got %d", h)
		}
		if h, _ := codeHits(producer("obfuscated", "eval(atob(x))"), "ISSUE-715"); h != 1 {
			t.Fatalf("producer obfuscated: want 1 ISSUE-715, got %d", h)
		}
	})

	t.Run("unverified → ISSUE-716 low, never a pass", func(t *testing.T) {
		if h, _ := codeHits(consumer("unverified", ""), "ISSUE-716"); h != 1 {
			t.Fatalf("consumer unverified: want 1 ISSUE-716, got %d", h)
		}
	})

	t.Run("data tier and absent signal stay silent", func(t *testing.T) {
		for _, code := range []string{"ISSUE-714", "ISSUE-715", "ISSUE-716"} {
			if h, _ := codeHits(consumer("data", "x"), code); h != 0 {
				t.Fatalf("data tier fired %s (%d)", code, h)
			}
		}
		absent := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			Jobs:     []ir.Job{{Name: "b", Uses: []ir.Action{{Uses: "actions/checkout@v4", Metadata: &ir.ActionMetadata{RefKind: "tag"}}}}},
		}
		for _, code := range []string{"ISSUE-714", "ISSUE-715", "ISSUE-716"} {
			if h, _ := codeHits(absent, code); h != 0 {
				t.Fatalf("absent signal fired %s (%d)", code, h)
			}
		}
	})
}

// TestIssue108_ActionArchivedRepo locks in the three branches of the
// archived-repo rule: archived=true positive, archived=false negative,
// and missing-metadata silent abstain (no false positive when the
// GitHub API enrichment did not run).
func TestIssue108_ActionArchivedRepo(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	t.Run("archived=true fires with uses field on the finding", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			Jobs: []ir.Job{{
				Name: "release",
				Uses: []ir.Action{
					{Uses: "archived-org/release-action@v1", Line: 10, Name: "Release", Metadata: &ir.ActionMetadata{RepoArchived: true}},
				},
			}},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		hits := 0
		for _, f := range findings {
			if f.Code != "ISSUE-702" {
				continue
			}
			hits++
			if uses, ok := f.Data["uses"].(string); !ok || uses != "archived-org/release-action@v1" {
				t.Errorf("ISSUE-702 finding missing/wrong uses field: %v", f.Data["uses"])
			}
			if step, ok := f.Data["step"].(string); !ok || step != "Release" {
				t.Errorf("ISSUE-702 finding missing/wrong step field: %v", f.Data["step"])
			}
		}
		if hits != 1 {
			t.Fatalf("expected 1 ISSUE-702 finding, got %d", hits)
		}
	})

	t.Run("archived=false stays silent", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			Jobs: []ir.Job{{
				Name: "release",
				Uses: []ir.Action{
					{Uses: "actions/checkout@v4", Metadata: &ir.ActionMetadata{RepoArchived: false}},
				},
			}},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		for _, f := range findings {
			if f.Code == "ISSUE-702" {
				t.Fatalf("ISSUE-702 must not fire when archived=false; got %+v", f)
			}
		}
	})

	t.Run("missing metadata stays silent", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			Jobs: []ir.Job{{
				Name: "release",
				Uses: []ir.Action{
					{Uses: "actions/checkout@v4"}, // no Metadata
				},
			}},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		for _, f := range findings {
			if f.Code == "ISSUE-702" {
				t.Fatalf("ISSUE-702 must abstain when metadata is missing; got %+v", f)
			}
		}
	})
}

// TestIssue713_ActionAuthorizedSources exercises the authorized-sources
// supply-chain rule across its trust paths: GitHub-official owners, an
// exact/wildcard allowlist, and a minimum-stars floor — plus the
// negative cases (unauthorized owner fires) and the abstain cases
// (local/docker refs, missing config, missing star metadata).
func TestIssue713_ActionAuthorizedSources(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	// hits713 evaluates a single-job pipeline and returns the set of
	// `uses` values flagged by ISSUE-713.
	hits713 := func(t *testing.T, cfg map[string]any, actions []ir.Action, reusable string) []string {
		t.Helper()
		job := ir.Job{Name: "build", Uses: actions, ReusableWorkflowUses: reusable}
		pipeline := &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Jobs: []ir.Job{job}}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		var out []string
		for _, f := range findings {
			if f.Code != "ISSUE-713" {
				continue
			}
			if uses, ok := f.Data["uses"].(string); ok {
				out = append(out, uses)
			}
		}
		sort.Strings(out)
		return out
	}

	// Default-shaped config: official trusted, an exact and a wildcard
	// allowlist entry, no star floor.
	allowlistCfg := map[string]any{
		"githubActionMustComeFromAuthorizedSources": map[string]any{
			"trustGithubOfficialActions": true,
			"minimumStars":               0,
			"trustedGithubActions":       []any{"mycompany/*", "jdx/mise-action"},
		},
	}

	t.Run("official and allowlisted actions stay silent", func(t *testing.T) {
		got := hits713(t, allowlistCfg, []ir.Action{
			{Uses: "actions/checkout@v4"},
			{Uses: "github/codeql-action@v3"},
			{Uses: "mycompany/internal-action@v1"},
			{Uses: "mycompany/another/path@abc123"}, // composite ref under wildcard
			{Uses: "jdx/mise-action@v2"},
		}, "")
		if len(got) != 0 {
			t.Fatalf("expected no findings, got %v", got)
		}
	})

	t.Run("unauthorized owner fires", func(t *testing.T) {
		got := hits713(t, allowlistCfg, []ir.Action{
			{Uses: "actions/checkout@v4"},                                           // trusted (official)
			{Uses: "random/evil-action@v1", Line: 10, Name: "Run untrusted action"}, // not trusted
			{Uses: "jdx/other-action@v1"},                                           // jdx exact entry is mise-action only
		}, "")
		want := []string{"jdx/other-action@v1", "random/evil-action@v1"}
		if !stringSlicesEqual(got, want) {
			t.Fatalf("expected %v, got %v", want, got)
		}
	})

	t.Run("official trust can be disabled", func(t *testing.T) {
		cfg := map[string]any{
			"githubActionMustComeFromAuthorizedSources": map[string]any{
				"trustGithubOfficialActions": false,
				"minimumStars":               0,
				"trustedGithubActions":       []any{"mycompany/*"},
			},
		}
		got := hits713(t, cfg, []ir.Action{{Uses: "actions/checkout@v4"}}, "")
		want := []string{"actions/checkout@v4"}
		if !stringSlicesEqual(got, want) {
			t.Fatalf("expected official action flagged when trust off, got %v", got)
		}
	})

	t.Run("minimum stars trusts popular, flags low-star, abstains on unknown", func(t *testing.T) {
		cfg := map[string]any{
			"githubActionMustComeFromAuthorizedSources": map[string]any{
				"trustGithubOfficialActions": true,
				"minimumStars":               100,
				"trustedGithubActions":       []any{},
			},
		}
		got := hits713(t, cfg, []ir.Action{
			// 5000 stars is over the floor → trusted.
			{Uses: "popular/action@v1", Metadata: &ir.ActionMetadata{StargazersCount: 5000}},
			// 3 stars is below the floor → flagged.
			{Uses: "tiny/action@v1", Metadata: &ir.ActionMetadata{StargazersCount: 3}},
			// No metadata → no star data; falls back to the allowlist,
			// which it is not in → flagged (for unauthorized source).
			{Uses: "unknown/action@v1"},
		}, "")
		// popular is trusted by stars; tiny is below the floor; unknown
		// has no star data and is in no allowlist, so it is flagged for
		// being from an unauthorized source (NOT for missing stars).
		want := []string{"tiny/action@v1", "unknown/action@v1"}
		if !stringSlicesEqual(got, want) {
			t.Fatalf("expected %v, got %v", want, got)
		}
	})

	t.Run("local and docker refs are exempt", func(t *testing.T) {
		got := hits713(t, allowlistCfg, []ir.Action{
			{Uses: "./.github/actions/local"},
			{Uses: "docker://gcr.io/distroless/static@sha256:abc"},
		}, "")
		if len(got) != 0 {
			t.Fatalf("expected local/docker refs exempt, got %v", got)
		}
	})

	t.Run("reusable workflow from unauthorized source fires", func(t *testing.T) {
		got := hits713(t, allowlistCfg, nil, "random/repo/.github/workflows/ci.yml@v1")
		want := []string{"random/repo/.github/workflows/ci.yml@v1"}
		if !stringSlicesEqual(got, want) {
			t.Fatalf("expected reusable workflow flagged, got %v", got)
		}
	})

	t.Run("reusable workflow under wildcard stays silent", func(t *testing.T) {
		got := hits713(t, allowlistCfg, nil, "mycompany/repo/.github/workflows/ci.yml@v1")
		if len(got) != 0 {
			t.Fatalf("expected allowlisted reusable workflow silent, got %v", got)
		}
	})

	t.Run("no config means the control is silent", func(t *testing.T) {
		got := hits713(t, nil, []ir.Action{{Uses: "random/evil-action@v1"}}, "")
		if len(got) != 0 {
			t.Fatalf("expected silence without config, got %v", got)
		}
	})

	// hits713Repo is hits713 with a scanned-repo projectPath, for the
	// same-org trust path.
	hits713Repo := func(t *testing.T, cfg map[string]any, projectPath string, actions []ir.Action) []string {
		t.Helper()
		pipeline := &ir.NormalizedPipeline{
			Provider:    ir.ProviderGitHub,
			ProjectPath: projectPath,
			Jobs:        []ir.Job{{Name: "build", Uses: actions}},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		var out []string
		for _, f := range findings {
			if f.Code != "ISSUE-713" {
				continue
			}
			if uses, ok := f.Data["uses"].(string); ok {
				out = append(out, uses)
			}
		}
		sort.Strings(out)
		return out
	}

	// Default config: official trusted, same-org trusted (default), no
	// allowlist, no star floor.
	defaultCfg := map[string]any{
		"githubActionMustComeFromAuthorizedSources": map[string]any{
			"trustGithubOfficialActions": true,
			"minimumStars":               0,
		},
	}

	t.Run("same-org actions trusted by default, other orgs flagged", func(t *testing.T) {
		got := hits713Repo(t, defaultCfg, "myorg/myrepo", []ir.Action{
			{Uses: "myorg/internal-action@v1"}, // same org → trusted
			{Uses: "myorg/tools/setup@abc123"}, // same org, composite → trusted
			{Uses: "other-org/some-action@v1"}, // different org → flagged
		})
		want := []string{"other-org/some-action@v1"}
		if !stringSlicesEqual(got, want) {
			t.Fatalf("expected %v, got %v", want, got)
		}
	})

	t.Run("same-org match is case-insensitive", func(t *testing.T) {
		got := hits713Repo(t, defaultCfg, "MyOrg/repo", []ir.Action{
			{Uses: "myorg/action@v1"},
		})
		if len(got) != 0 {
			t.Fatalf("expected case-insensitive same-org trust, got %v", got)
		}
	})

	t.Run("same-org trust can be disabled", func(t *testing.T) {
		cfg := map[string]any{
			"githubActionMustComeFromAuthorizedSources": map[string]any{
				"trustGithubOfficialActions": true,
				"trustSameOrgActions":        false,
				"minimumStars":               0,
			},
		}
		got := hits713Repo(t, cfg, "myorg/myrepo", []ir.Action{{Uses: "myorg/internal-action@v1"}})
		want := []string{"myorg/internal-action@v1"}
		if !stringSlicesEqual(got, want) {
			t.Fatalf("expected same-org flagged when trust off, got %v", got)
		}
	})

	t.Run("same-org abstains when projectPath is unknown", func(t *testing.T) {
		got := hits713Repo(t, defaultCfg, "", []ir.Action{{Uses: "myorg/internal-action@v1"}})
		want := []string{"myorg/internal-action@v1"}
		if !stringSlicesEqual(got, want) {
			t.Fatalf("expected flagged with no projectPath, got %v", got)
		}
	})
}

// TestIssue115_SuperfluousAction flags peter-evans/create-pull-request
// and similar third-party wrappers.
func TestIssue115_SuperfluousAction(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_peter_evans_pr.yml", []string{"violation_peter_evans_pr/open-pr"}},
		{"clean.yml", nil},
	}
	runGitHubFixtureCases(t, "ISSUE-711", cases)
}

// TestIssue213_UnsafeGitHubContextDump flags jobs that serialise
// the entire `github` context via toJson(github).
func TestIssue213_UnsafeGitHubContextDump(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_tojson_github_event.yml", []string{"violation_tojson_github_event/report"}},
		{"clean.yml", nil},
	}
	runGitHubFixtureCases(t, "ISSUE-213", cases)
}

// TestIssue214_UnpinnedPackageInstall flags `pip install pkg` /
// `npm install pkg` without a pinned version or lockfile.
func TestIssue214_UnpinnedPackageInstall(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_pip_unpinned.yml", []string{"violation_pip_unpinned/test"}},
		{"clean.yml", nil},
	}
	runGitHubFixtureCases(t, "ISSUE-214", cases)
}

// TestProviderGuards_SuppressGitHubOnlyRulesOnGitLab exercises the
// `input.pipeline.provider == "github"` guards in unpinned_package_install.rego
// (ISSUE-214) and workflow_obfuscation.rego (ISSUE-420) in isolation
// (getplumber/plumber#349). Those rules read generic IR fields (job.scripts /
// job.variables) that GitLab pipelines populate too, so without the guard they
// fire on a GitLab run. The guard is defense-in-depth: the catalog gate
// (FilterFindingsByEnabledControls) also drops these GitHub-only findings, so a
// test routed through evaluatePolicies cannot tell the rego guard from the
// gate — delete the guard and that path still passes. These cases call
// engine.Evaluate directly (no catalog filter): the same job shape must FIRE on
// GitHub (proving the fixture is a genuine violation, so the GitLab assertion
// is not vacuous) and stay SILENT on GitLab (proving the guard suppresses it).
func TestProviderGuards_SuppressGitHubOnlyRulesOnGitLab(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	countCode := func(t *testing.T, provider ir.Provider, job ir.Job, code string) int {
		t.Helper()
		pipeline := &ir.NormalizedPipeline{Provider: provider, Jobs: []ir.Job{job}}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		n := 0
		for _, f := range findings {
			if f.Code == code {
				n++
			}
		}
		return n
	}

	cases := []struct {
		name string
		code string
		job  ir.Job
	}{
		{
			name: "ISSUE-214 bare pip install (unpinned_package_install.rego)",
			code: "ISSUE-214",
			job:  ir.Job{Name: "build", Scripts: []string{"pip install requests"}},
		},
		{
			// \u200b is a U+200B zero-width space embedded in the script line.
			name: "ISSUE-420 zero-width unicode (workflow_obfuscation.rego)",
			code: "ISSUE-420",
			job:  ir.Job{Name: "deploy", Scripts: []string{"echo hello\u200bworld"}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := countCode(t, ir.ProviderGitHub, tc.job, tc.code); got == 0 {
				t.Fatalf("%s: expected the shape to fire on a GitHub pipeline (else the GitLab check is vacuous), got 0", tc.code)
			}
			if got := countCode(t, ir.ProviderGitLab, tc.job, tc.code); got != 0 {
				t.Errorf("%s: provider guard missing/broken — fired %d time(s) on a GitLab pipeline, want 0", tc.code, got)
			}
		})
	}
}

// TestIssue112_ReleaseWorkflowUnsigned flags release jobs that
// publish artefacts without any signing step.
func TestIssue112_ReleaseWorkflowUnsigned(t *testing.T) {
	cases := []struct {
		fixture      string
		expectedHits []string
	}{
		{"violation_release_unsigned.yml", []string{"violation_release_unsigned/publish"}},
		{"clean_cosign.yml", nil},
	}
	runGitHubFixtureCases(t, "ISSUE-712", cases)
}

// TestIssue609_SASTWorkflowMissing flags repos with workflows but
// no SAST action invocation.
func TestIssue609_SASTWorkflowMissing(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	t.Run("no-sast", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			Jobs: []ir.Job{{
				Name:       "build",
				OriginFile: "/tmp/.github/workflows/build.yml",
				Uses:       []ir.Action{{Uses: "actions/checkout@v4"}},
			}},
		}
		findings, _ := evaluateStrict(engine, context.Background(), pipeline, nil)
		hits := 0
		for _, f := range findings {
			if f.Code == "ISSUE-904" {
				hits++
			}
		}
		if hits != 1 {
			t.Fatalf("expected 1 ISSUE-904, got %d", hits)
		}
	})
	t.Run("has-sast", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			Jobs: []ir.Job{{
				Name:       "analyze",
				OriginFile: "/tmp/.github/workflows/codeql.yml",
				Uses:       []ir.Action{{Uses: "github/codeql-action/analyze@v3"}},
			}},
		}
		findings, _ := evaluateStrict(engine, context.Background(), pipeline, nil)
		for _, f := range findings {
			if f.Code == "ISSUE-904" {
				t.Fatalf("unexpected ISSUE-904 on SAST-equipped repo: %+v", f)
			}
		}
	})
}

// TestIssue608_DependencyUpdateToolMissing flags repos with
// workflows but neither dependabot nor renovate config.
func TestIssue608_DependencyUpdateToolMissing(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	baseJobs := []ir.Job{{Name: "build", OriginFile: "/tmp/.github/workflows/build.yml"}}
	t.Run("no-tool", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Jobs: baseJobs}
		findings, _ := evaluateStrict(engine, context.Background(), pipeline, nil)
		hits := 0
		for _, f := range findings {
			if f.Code == "ISSUE-903" {
				hits++
			}
		}
		if hits != 1 {
			t.Fatalf("expected 1 ISSUE-903, got %d", hits)
		}
	})
	t.Run("has-dependabot", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider:   ir.ProviderGitHub,
			Jobs:       baseJobs,
			Dependabot: &ir.DependabotConfig{Path: "/tmp/.github/dependabot.yml"},
		}
		findings, _ := evaluateStrict(engine, context.Background(), pipeline, nil)
		for _, f := range findings {
			if f.Code == "ISSUE-903" {
				t.Fatalf("unexpected ISSUE-903 on dependabot-equipped repo: %+v", f)
			}
		}
	})
	t.Run("has-renovate", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider:           ir.ProviderGitHub,
			Jobs:               baseJobs,
			RenovateConfigPath: "/tmp/renovate.json",
		}
		findings, _ := evaluateStrict(engine, context.Background(), pipeline, nil)
		for _, f := range findings {
			if f.Code == "ISSUE-903" {
				t.Fatalf("unexpected ISSUE-903 on renovate-equipped repo: %+v", f)
			}
		}
	})
}

// TestIssue610_SecurityPolicyMissing flags repos with workflows
// but no SECURITY.md.
func TestIssue610_SecurityPolicyMissing(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	baseJobs := []ir.Job{{Name: "build", OriginFile: "/tmp/.github/workflows/build.yml"}}
	t.Run("missing", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Jobs: baseJobs}
		findings, _ := evaluateStrict(engine, context.Background(), pipeline, nil)
		hits := 0
		for _, f := range findings {
			if f.Code == "ISSUE-905" {
				hits++
			}
		}
		if hits != 1 {
			t.Fatalf("expected 1 ISSUE-905, got %d", hits)
		}
	})
	t.Run("present", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider:           ir.ProviderGitHub,
			Jobs:               baseJobs,
			SecurityPolicyPath: "/tmp/SECURITY.md",
		}
		findings, _ := evaluateStrict(engine, context.Background(), pipeline, nil)
		for _, f := range findings {
			if f.Code == "ISSUE-905" {
				t.Fatalf("unexpected ISSUE-905: %+v", f)
			}
		}
	})
}

// TestIssue107_DockerfileUnpinnedBase flags FROM directives
// without a @sha256 digest.
func TestIssue107_DockerfileUnpinnedBase(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitHub,
		Dockerfiles: []ir.Dockerfile{
			{
				Path: "/tmp/Dockerfile",
				Bases: []ir.DockerfileBase{
					{Image: "alpine:3.20", Line: 1, PinnedByDigest: false},
					{Image: "node:20@sha256:abc123", Line: 7, PinnedByDigest: true},
					{Image: "scratch", Line: 12, PinnedByDigest: false},
					{Image: "builder", Line: 15, PinnedByDigest: false},
				},
			},
		},
	}
	findings, _ := evaluateStrict(engine, context.Background(), pipeline, nil)
	hits := 0
	for _, f := range findings {
		if f.Code == "ISSUE-706" {
			hits++
		}
	}
	if hits != 1 {
		t.Fatalf("expected 1 ISSUE-706 (alpine:3.20 unpinned), got %d", hits)
	}
}

// TestIssue416_RequiredActionMissing covers the GitHub counterpart
// of ISSUE-408 and pins row 107 (platform QUESTIONS, 2026-09-18):
// when no requiredGroups alternative is satisfied the rule emits ONE
// finding for the whole policy, carrying every missing action or
// reusable workflow as data (one list per alternative, in config
// order). Verifies (a) step-level uses, (b) job-level reusable
// workflow uses, (c) ref-agnostic match, (d) slash-guard against
// accidental prefix collisions, and (e) the outer-OR satisfaction
// short-circuit.
func TestIssue416_RequiredActionMissing(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	cfg := map[string]any{
		"workflowMustIncludeRequiredActions": map[string]any{
			"requiredGroups": []any{
				[]any{"myorg/sast-scan", "myorg/policy/.github/workflows/policy.yml"},
				[]any{"myorg/full-security"},
			},
		},
	}

	const allMissing = `no required action or reusable workflow group is satisfied: group 0 missing "myorg/sast-scan", "myorg/policy/.github/workflows/policy.yml"; group 1 missing "myorg/full-security"`

	t.Run("no group satisfied names every missing entry once", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			Jobs: []ir.Job{
				{
					Name: "ci/lint",
					Uses: []ir.Action{{Uses: "actions/checkout@v4"}},
				},
			},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		assertOneMissingGroupsFinding(t, findings, "ISSUE-417", allMissing,
			[][]string{
				{"myorg/sast-scan", "myorg/policy/.github/workflows/policy.yml"},
				{"myorg/full-security"},
			},
			"requiredAction", "required", "groupIndex")
	})

	t.Run("a half-satisfied group reports only what it still misses", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			Jobs: []ir.Job{
				{
					Name: "ci/security",
					Uses: []ir.Action{{Uses: "myorg/sast-scan@v2"}},
				},
			},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		assertOneMissingGroupsFinding(t, findings, "ISSUE-417",
			`no required action or reusable workflow group is satisfied: group 0 missing "myorg/policy/.github/workflows/policy.yml"; group 1 missing "myorg/full-security"`,
			[][]string{
				{"myorg/policy/.github/workflows/policy.yml"},
				{"myorg/full-security"},
			},
			"requiredAction", "required", "groupIndex")
	})

	t.Run("step-level uses with pinned SHA satisfies ref-agnostic match", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			Jobs: []ir.Job{
				{
					Name: "ci/security",
					Uses: []ir.Action{
						{Uses: "myorg/sast-scan@abc1234567890abc1234567890abc1234567890a"},
					},
				},
				{
					Name:                 "ci/policy-call",
					ReusableWorkflowUses: "myorg/policy/.github/workflows/policy.yml@v1",
				},
			},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		for _, f := range findings {
			if f.Code == "ISSUE-417" {
				t.Errorf("unexpected ISSUE-417 finding when first group fully satisfied: %+v", f)
			}
		}
	})

	t.Run("sub-action under required owner/repo counts as present", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			Jobs: []ir.Job{
				{
					Name: "ci/scan",
					Uses: []ir.Action{
						{Uses: "myorg/sast-scan/composite@v2"},
					},
				},
				{
					Name:                 "ci/policy-call",
					ReusableWorkflowUses: "myorg/policy/.github/workflows/policy.yml@v1",
				},
			},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		for _, f := range findings {
			if f.Code == "ISSUE-417" {
				t.Errorf("sub-action should satisfy the required owner/repo prefix, got finding %+v", f)
			}
		}
	})

	t.Run("slash-guard rejects accidental prefix collisions", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			Jobs: []ir.Job{
				{
					Name: "ci/lookalike",
					Uses: []ir.Action{
						{Uses: "myorg/sast-scan-fork@v1"},
					},
				},
			},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		// The lookalike fork satisfies nothing, so myorg/sast-scan stays in the
		// first group's missing list.
		assertOneMissingGroupsFinding(t, findings, "ISSUE-417", allMissing,
			[][]string{
				{"myorg/sast-scan", "myorg/policy/.github/workflows/policy.yml"},
				{"myorg/full-security"},
			},
			"requiredAction", "required", "groupIndex")
	})

	t.Run("any satisfied group short-circuits the whole policy", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			Jobs: []ir.Job{
				{
					Name: "ci/full",
					Uses: []ir.Action{
						{Uses: "myorg/full-security@v3"},
					},
				},
			},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		for _, f := range findings {
			if f.Code == "ISSUE-417" {
				t.Errorf("second group satisfied; first-group misses should not fire: %+v", f)
			}
		}
	})

	t.Run("empty config keeps the policy silent", func(t *testing.T) {
		pipeline := &ir.NormalizedPipeline{
			Provider: ir.ProviderGitHub,
			Jobs: []ir.Job{
				{Name: "ci/lint", Uses: []ir.Action{{Uses: "actions/checkout@v4"}}},
			},
		}
		findings, err := evaluateStrict(engine, context.Background(), pipeline, map[string]any{})
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		for _, f := range findings {
			if f.Code == "ISSUE-417" {
				t.Errorf("policy must abstain when no requiredGroups is configured, got %+v", f)
			}
		}
	})
}

// TestIssue323_FindingsCarryStructuredEvidence — issue #323: every
// line-anchored finding must expose its offending content as a
// structured Data field (the action ref as `uses`, the Dockerfile base
// as `image`, the checkout ref as `ref`, …), not only interpolated into
// the human-readable message. The per-control JSON issues[] projection
// strips message/file/line, so Data is the only channel through which
// machine consumers (Radar, dashboards) receive the evidence.
func TestIssue323_FindingsCarryStructuredEvidence(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}

	const oldSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const deadSHA = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"

	cases := []struct {
		name     string
		pipeline *ir.NormalizedPipeline
		cfg      map[string]any
		code     string
		want     map[string]string
	}{
		{
			name: "ISSUE-701 step-level action carries uses",
			pipeline: &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Jobs: []ir.Job{{
				Name: "build",
				Uses: []ir.Action{{Uses: "aquasecurity/trivy-action@0.28.0", Line: 10, Name: "Run Trivy scan"}},
			}}},
			cfg:  map[string]any{"actionsMustBePinnedByCommitSha": map[string]any{}},
			code: "ISSUE-701",
			want: map[string]string{"uses": "aquasecurity/trivy-action@0.28.0", "step": "Run Trivy scan"},
		},
		{
			name: "ISSUE-701 reusable workflow carries uses",
			pipeline: &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Jobs: []ir.Job{{
				Name:                 "call",
				ReusableWorkflowUses: "other/repo/.github/workflows/x.yml@main",
			}}},
			cfg:  map[string]any{"actionsMustBePinnedByCommitSha": map[string]any{}},
			code: "ISSUE-701",
			want: map[string]string{"uses": "other/repo/.github/workflows/x.yml@main"},
		},
		{
			name: "ISSUE-307 artipacked carries uses",
			pipeline: &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Jobs: []ir.Job{{
				Name: "build",
				Uses: []ir.Action{{Uses: "actions/checkout@v4", Line: 10, Name: "Checkout"}},
			}}},
			code: "ISSUE-307",
			want: map[string]string{"uses": "actions/checkout@v4", "step": "Checkout"},
		},
		{
			name: "ISSUE-402 ambiguous action ref carries uses",
			pipeline: &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Jobs: []ir.Job{{
				Name: "build",
				Uses: []ir.Action{{Uses: "owner/repo@v1", Line: 10, Name: "Build", Metadata: &ir.ActionMetadata{RefKind: "tag", RefExists: true, RefIsAmbiguous: true}}},
			}}},
			code: "ISSUE-402",
			want: map[string]string{"uses": "owner/repo@v1", "step": "Build"},
		},
		{
			name: "ISSUE-421 static publish token carries uses",
			pipeline: &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Jobs: []ir.Job{{
				Name: "publish",
				Uses: []ir.Action{{Uses: "pypa/gh-action-pypi-publish@v1", Line: 10, Name: "Publish to PyPI", With: map[string]any{"password": "${{ secrets.PYPI_TOKEN }}"}}},
			}}},
			code: "ISSUE-421",
			want: map[string]string{"uses": "pypa/gh-action-pypi-publish@v1", "step": "Publish to PyPI"},
		},
		{
			name: "ISSUE-705 cache write on a low-trust trigger carries the cache mode",
			pipeline: &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Jobs: []ir.Job{{
				Name:      "triage/label",
				Triggers:  []string{"issue_comment"},
				CacheMode: &ir.CacheModeDecl{Value: "write", Effective: "write", Line: 7, Level: "job"},
			}}},
			code: "ISSUE-705",
			want: map[string]string{"cacheMode": "write", "cacheModeLevel": "job"},
		},
		{
			name: "ISSUE-706 dockerfile base carries image",
			pipeline: &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Dockerfiles: []ir.Dockerfile{{
				Path:  "Dockerfile",
				Bases: []ir.DockerfileBase{{Image: "golang:1.25", Line: 1}},
			}}},
			code: "ISSUE-706",
			want: map[string]string{"image": "golang:1.25"},
		},
		{
			name: "ISSUE-707 impostor commit carries uses",
			pipeline: &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Jobs: []ir.Job{{
				Name: "build",
				Uses: []ir.Action{{Uses: "actions/checkout@" + deadSHA, Line: 10, Name: "Checkout", Metadata: &ir.ActionMetadata{RefKnownAbsent: true}}},
			}}},
			code: "ISSUE-707",
			want: map[string]string{"uses": "actions/checkout@" + deadSHA, "step": "Checkout"},
		},
		{
			name: "ISSUE-708 sha/comment mismatch carries uses and comment",
			pipeline: &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Jobs: []ir.Job{{
				Name: "build",
				Uses: []ir.Action{{Uses: "owner/repo@" + oldSHA, Line: 10, Name: "Checkout", Comment: "v4.1.0", Metadata: &ir.ActionMetadata{CommentVersion: "v4.1.0", CommentTagSha: deadSHA}}},
			}}},
			code: "ISSUE-708",
			want: map[string]string{"uses": "owner/repo@" + oldSHA, "comment": "v4.1.0", "step": "Checkout"},
		},
		{
			name: "ISSUE-708 tag/comment mismatch carries uses and comment",
			pipeline: &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Jobs: []ir.Job{{
				Name: "build",
				Uses: []ir.Action{{Uses: "owner/repo@v3", Comment: "v4.0.0", Metadata: &ir.ActionMetadata{RefKind: "tag"}}},
			}}},
			code: "ISSUE-708",
			want: map[string]string{"uses": "owner/repo@v3", "comment": "v4.0.0"},
		},
		{
			name: "ISSUE-709 stale pin carries uses",
			pipeline: &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Jobs: []ir.Job{{
				Name: "build",
				Uses: []ir.Action{{Uses: "owner/repo@" + oldSHA, Line: 10, Name: "Checkout", Metadata: &ir.ActionMetadata{LatestReleaseSha: deadSHA, LatestTag: "v5"}}},
			}}},
			code: "ISSUE-709",
			want: map[string]string{"uses": "owner/repo@" + oldSHA, "step": "Checkout"},
		},
		{
			name: "ISSUE-711 superfluous action carries uses",
			pipeline: &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Jobs: []ir.Job{{
				Name: "build",
				Uses: []ir.Action{{Uses: "nick-invision/retry@v2", Line: 10, Name: "Retry"}},
			}}},
			code: "ISSUE-711",
			want: map[string]string{"uses": "nick-invision/retry@v2", "step": "Retry"},
		},
		{
			name: "ISSUE-804 pull_request_target head checkout carries uses and ref",
			pipeline: &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Jobs: []ir.Job{{
				Name:     "pwn",
				Triggers: []string{"pull_request_target"},
				Uses:     []ir.Action{{Uses: "actions/checkout@v4", Line: 10, Name: "Checkout PR head", With: map[string]any{"ref": "${{ github.event.pull_request.head.sha }}"}}},
			}}},
			code: "ISSUE-804",
			want: map[string]string{"uses": "actions/checkout@v4", "ref": "${{ github.event.pull_request.head.sha }}", "step": "Checkout PR head"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := evaluateStrict(engine, context.Background(), tc.pipeline, tc.cfg)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			var hit *opaengine.Finding
			for i := range findings {
				if findings[i].Code == tc.code {
					hit = &findings[i]
					break
				}
			}
			if hit == nil {
				t.Fatalf("expected a %s finding, got none", tc.code)
			}
			for key, want := range tc.want {
				got, _ := hit.Data[key].(string)
				if got != want {
					t.Errorf("Data[%q] = %q, want %q", key, got, want)
				}
			}
		})
	}
}

// ISSUE-403 is about an include, not a job. Its identity used to be the include
// source smuggled through the job field, with componentName (a bare name, empty
// for non-component includes) as the only structured key.
func TestIssue403_OutdatedIncludeIdentifiesOnTheIncludePath(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		Includes: []ir.Include{
			{Kind: "component", Source: "gitlab.example.com/components/sast/sast", Ref: "1.0.0", Current: "1.1.0"},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	assertSubjectKey(t, findings, "ISSUE-403", "includePath",
		[]string{"gitlab.example.com/components/sast/sast"})
	assertNoJob(t, findings, "ISSUE-403")
}

// ISSUE-402's GitLab block is about an include. Its GitHub block, which flags an
// ambiguous action ref inside a job, keeps its job name and its uses subject.
func TestIssue402_AmbiguousIncludeIdentifiesOnTheIncludePath(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitLab,
		Includes: []ir.Include{
			{Kind: "component", Source: "gitlab.example.com/components/sast/sast", Ref: "v1", RefIsAmbiguous: true},
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	assertSubjectKey(t, findings, "ISSUE-402", "includePath",
		[]string{"gitlab.example.com/components/sast/sast"})
	assertNoJob(t, findings, "ISSUE-402")
}

// TestUnresolvedImageGuardAbstains pins the `not job.image.unresolved`
// guard the image rules gained in platform mode's audit (the re-raised
// review debate): an image reference that still held a $VARIABLE parses
// into registry/name/tag fields that are present and WRONG, so ISSUE-101
// and ISSUE-102 must abstain on it - and the SAME literal reference without
// the flag must still fire both, which is what keeps the guard from being
// an evasion route for fully-literal violations.
func TestUnresolvedImageGuardAbstains(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := map[string]any{
		"imageMutableTag":        map[string]any{"forbiddenTags": []string{"latest"}},
		"imageAuthorizedSources": map[string]any{"trustedUrls": []string{"registry.corp.example/"}},
	}
	job := func(unresolved bool) *ir.NormalizedPipeline {
		return &ir.NormalizedPipeline{
			Provider: ir.ProviderGitLab,
			Jobs: []ir.Job{{
				Name: "deploy",
				Image: &ir.Image{
					Registry:   "evil.example.com",
					Name:       "app",
					Tag:        "latest",
					Unresolved: unresolved,
				},
			}},
		}
	}

	unresolvedFindings, err := evaluateStrict(engine, context.Background(), job(true), cfg)
	if err != nil {
		t.Fatalf("evaluate unresolved: %v", err)
	}
	for _, code := range []string{"ISSUE-101", "ISSUE-102"} {
		if got := countCode(unresolvedFindings, code); got != 0 {
			t.Errorf("%s fired %d time(s) on an UNRESOLVED reference: the parsed fields describe a placeholder, not an image", code, got)
		}
	}

	resolvedFindings, err := evaluateStrict(engine, context.Background(), job(false), cfg)
	if err != nil {
		t.Fatalf("evaluate resolved: %v", err)
	}
	for _, code := range []string{"ISSUE-101", "ISSUE-102"} {
		if got := countCode(resolvedFindings, code); got == 0 {
			t.Errorf("%s did not fire on the identical RESOLVED violation: the guard must never shield a literal reference", code)
		}
	}
}

func TestIssue507_ProjectMemberQuota(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	counts := &ir.MemberCounts{Owners: 3, Maintainers: 1, Developers: 5, Total: 12}
	known := &ir.NormalizedPipeline{Provider: ir.ProviderGitLab, ProjectMembersKnown: true, ProjectMembers: counts}

	// Positive: owners above max, maintainers below min, developers inside
	// their bounds, total exactly on its inclusive max. One finding per
	// violated role, none for the compliant ones.
	cfg := map[string]any{
		"numberOfProjectMembersMustRespectQuota": map[string]any{
			"ownerMax":      2,
			"maintainerMin": 2,
			"developerMin":  1,
			"developerMax":  10,
			"totalMax":      12,
		},
	}
	findings, err := evaluateStrict(engine, context.Background(), known, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got := countCode(findings, "ISSUE-507"); got != 2 {
		t.Fatalf("expected 2 ISSUE-507 findings (owner above max, maintainer below min), got %d: %+v", got, findings)
	}
	assertSubjectKey(t, findings, "ISSUE-507", "role", []string{"maintainer", "owner"})

	messageForRole := func(role string) (string, map[string]any) {
		t.Helper()
		for _, f := range findings {
			if f.Code == "ISSUE-507" && f.Data["role"] == role {
				return f.Message, f.Data
			}
		}
		t.Fatalf("no ISSUE-507 finding for role %q", role)
		return "", nil
	}
	ownerMsg, ownerData := messageForRole("owner")
	if !strings.Contains(ownerMsg, "3 owners") || !strings.Contains(ownerMsg, "above the quota maximum of 2") {
		t.Errorf("owner message must name the count and the exceeded maximum: %q", ownerMsg)
	}
	if ownerData["currentCount"] != json.Number("3") && ownerData["currentCount"] != 3 && ownerData["currentCount"] != float64(3) {
		t.Errorf("currentCount = %v (%T), want 3", ownerData["currentCount"], ownerData["currentCount"])
	}
	if _, has := ownerData["authorizedMin"]; has {
		t.Errorf("ownerMin is unset, so authorizedMin must be absent from the finding: %v", ownerData)
	}
	if v, has := ownerData["authorizedMax"]; !has || fmt.Sprint(v) != "2" {
		t.Errorf("authorizedMax must be present and equal 2 when ownerMax is 2: %v", ownerData)
	}
	maintMsg, maintData := messageForRole("maintainer")
	if v, has := maintData["authorizedMin"]; !has || fmt.Sprint(v) != "2" {
		t.Errorf("authorizedMin must be present and equal 2 when maintainerMin is 2: %v", maintData)
	}
	if !strings.Contains(maintMsg, "1 maintainer,") || !strings.Contains(maintMsg, "below the quota minimum of 2") {
		t.Errorf("maintainer message must read as the singular and name the minimum: %q", maintMsg)
	}

	// Total: the inclusive edge above is silent, one past it fires.
	over := &ir.NormalizedPipeline{Provider: ir.ProviderGitLab, ProjectMembersKnown: true,
		ProjectMembers: &ir.MemberCounts{Owners: 1, Maintainers: 2, Developers: 5, Total: 13}}
	findings, err = evaluateStrict(engine, context.Background(), over, map[string]any{
		"numberOfProjectMembersMustRespectQuota": map[string]any{"totalMax": 12},
	})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got := countCode(findings, "ISSUE-507"); got != 1 {
		t.Fatalf("total 13 against totalMax 12: expected 1 finding, got %d", got)
	}
	assertSubjectKey(t, findings, "ISSUE-507", "role", []string{"total"})
	totalMsg, _ := messageForRole("total")
	if !strings.Contains(totalMsg, "13 members") || !strings.Contains(totalMsg, "above the quota maximum of 12") {
		t.Errorf("total message must name the count and the exceeded maximum: %q", totalMsg)
	}

	// quota evaluates one configuration against one set of counts.
	quota := func(c ir.MemberCounts, bounds map[string]any) []opaengine.Finding {
		t.Helper()
		p := &ir.NormalizedPipeline{Provider: ir.ProviderGitLab, ProjectMembersKnown: true, ProjectMembers: &c}
		out, err := evaluateStrict(engine, context.Background(), p, map[string]any{"numberOfProjectMembersMustRespectQuota": bounds})
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		return out
	}

	// Min inclusive edge: exactly the minimum is silent.
	if got := countCode(quota(ir.MemberCounts{Maintainers: 1, Total: 1}, map[string]any{"maintainerMin": 1}), "ISSUE-507"); got != 0 {
		t.Fatalf("1 maintainer against maintainerMin 1 must be silent, got %d", got)
	}

	// min == max on one role: on the value is silent, one past fires once
	// carrying both bounds.
	if got := countCode(quota(ir.MemberCounts{Developers: 5, Total: 5}, map[string]any{"developerMin": 5, "developerMax": 5}), "ISSUE-507"); got != 0 {
		t.Fatalf("5 developers against developerMin=developerMax=5 must be silent, got %d", got)
	}
	findings = quota(ir.MemberCounts{Developers: 6, Total: 6}, map[string]any{"developerMin": 5, "developerMax": 5})
	if got := countCode(findings, "ISSUE-507"); got != 1 {
		t.Fatalf("6 developers against developerMin=developerMax=5: expected 1 finding, got %d", got)
	}
	_, devData := messageForRole("developer")
	if fmt.Sprint(devData["authorizedMin"]) != "5" || fmt.Sprint(devData["authorizedMax"]) != "5" {
		t.Errorf("min == max finding must carry both bounds: %v", devData)
	}

	// ownerMax 0 is a real bound (no owners allowed), not an unset one.
	findings = quota(ir.MemberCounts{Owners: 1, Total: 1}, map[string]any{"ownerMax": 0})
	if got := countCode(findings, "ISSUE-507"); got != 1 {
		t.Fatalf("1 owner against ownerMax 0: expected 1 finding, got %d", got)
	}
	if _, zeroData := messageForRole("owner"); fmt.Sprint(zeroData["authorizedMax"]) != "0" {
		t.Errorf("authorizedMax must be present and equal 0: %v", zeroData)
	}

	// Inverted bounds (min > max; the platform does not validate them) with a
	// count between them: one finding per role, the max finding wins.
	findings = quota(ir.MemberCounts{Owners: 3, Total: 3}, map[string]any{"ownerMin": 5, "ownerMax": 2})
	if got := countCode(findings, "ISSUE-507"); got != 1 {
		t.Fatalf("inverted owner bounds must yield exactly 1 finding, got %d: %+v", got, findings)
	}
	invMsg, invData := messageForRole("owner")
	if !strings.Contains(invMsg, "above the quota maximum of 2") {
		t.Errorf("the max finding must win on inverted bounds: %q", invMsg)
	}
	if fmt.Sprint(invData["authorizedMax"]) != "2" || fmt.Sprint(invData["authorizedMin"]) != "5" {
		t.Errorf("inverted-bounds finding must carry both bounds as set: %v", invData)
	}

	// Unset bounds assert nothing: an enabled block with no key is silent.
	findings, err = evaluateStrict(engine, context.Background(), known, map[string]any{
		"numberOfProjectMembersMustRespectQuota": map[string]any{},
	})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got := countCode(findings, "ISSUE-507"); got != 0 {
		t.Fatalf("no bound set must produce no finding, got %d", got)
	}

	// Abstain: counts not known (unreadable listing, degraded lane) must not
	// produce a verdict even when the zero counts would violate a minimum.
	unknown := &ir.NormalizedPipeline{Provider: ir.ProviderGitLab, ProjectMembersKnown: false}
	findings, err = evaluateStrict(engine, context.Background(), unknown, map[string]any{
		"numberOfProjectMembersMustRespectQuota": map[string]any{"ownerMin": 1},
	})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got := countCode(findings, "ISSUE-507"); got != 0 {
		t.Fatalf("unknown counts must abstain, got %d findings", got)
	}

	// Provider guard: the same input on GitHub is silent.
	gh := &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, ProjectMembersKnown: true, ProjectMembers: counts}
	findings, err = evaluateStrict(engine, context.Background(), gh, cfg)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if got := countCode(findings, "ISSUE-507"); got != 0 {
		t.Fatalf("a GitLab-only rule fired on GitHub: %d findings", got)
	}
}

// TestIssue718_WorkflowLockfileMissingReference flags each remote action
// the collector marked lockfileUnlisted, with the consequence the runner
// gives it (getplumber-examples/github-actions-miscellaneous-knowledge,
// test/2026-12-18-lockfile-local-actions): a step of the workflow stops
// the run (50313074114), a step of a `./` composite fails it, with the
// migration as the fix (50313071566), and so does one of a `$/` composite
// (50313443673).
func TestIssue718_WorkflowLockfileMissingReference(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cases := []struct {
		name string
		use  ir.Action
		want string
	}{
		{"listed", ir.Action{Uses: "actions/checkout@v4", LockedByLockfile: true}, ""},
		{"step of the workflow", ir.Action{Uses: "actions/setup-node@v4", Name: "Set up node", Line: 12, LockfileUnlisted: true},
			`job "ci/build" uses "actions/setup-node@v4", which its workflow's lockfile entry does not list: the run does not start — run gh actions-lock`},
		{"step of a ./ composite", ir.Action{Uses: "actions/github-script@v7", LockfileUnlisted: true, Nested: true, Via: []string{"./.github/actions/inner"}},
			`job "ci/build" uses "actions/github-script@v7", which its workflow's lockfile entry does not list: the composite step fails, pulled in via ./.github/actions/inner — run gh actions-lock --migrate-local-actions`},
		{"step of a $/ composite", ir.Action{Uses: "actions/github-script@v7", LockfileUnlisted: true, Nested: true, Via: []string{"$/.github/actions/inner"}},
			`job "ci/build" uses "actions/github-script@v7", which its workflow's lockfile entry does not list: the composite step fails, pulled in via $/.github/actions/inner — run gh actions-lock`},
		{"step of a ./ composite inside a $/ one", ir.Action{Uses: "actions/github-script@v7", LockfileUnlisted: true, Nested: true, Via: []string{"$/.github/actions/outer", "./.github/actions/inner"}},
			`job "ci/build" uses "actions/github-script@v7", which its workflow's lockfile entry does not list: the composite step fails, pulled in via $/.github/actions/outer > ./.github/actions/inner — change uses: ./.github/actions/inner to $/.github/actions/inner in the composite that calls it, then run gh actions-lock`},
		{"step of a ./ composite inside a ./ one", ir.Action{Uses: "actions/github-script@v7", LockfileUnlisted: true, Nested: true, Via: []string{"./.github/actions/outer", "./.github/actions/inner"}},
			`job "ci/build" uses "actions/github-script@v7", which its workflow's lockfile entry does not list: the composite step fails, pulled in via ./.github/actions/outer > ./.github/actions/inner — change uses: ./.github/actions/inner to $/.github/actions/inner in the composite that calls it, then run gh actions-lock --migrate-local-actions`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Jobs: []ir.Job{{Name: "ci/build", OriginFile: ".github/workflows/ci.yml", Uses: []ir.Action{tc.use}}}}
			findings, err := evaluateStrict(engine, context.Background(), p, nil)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			var got []string
			for _, f := range findings {
				if f.Code == "ISSUE-718" {
					if f.Severity != "medium" {
						t.Errorf("severity = %q, want medium", f.Severity)
					}
					got = append(got, f.Message)
				}
			}
			var want []string
			if tc.want != "" {
				want = []string{tc.want}
			}
			if !slices.Equal(got, want) {
				t.Errorf("ISSUE-718 messages = %q, want %q", got, want)
			}
		})
	}
}
