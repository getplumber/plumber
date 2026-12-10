package capability

import (
	"reflect"
	"testing"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/internal/ir"
)

// githubPipe is a GitHub pipeline whose deploy job reads secrets through the OIDC
// permission (a provider field the bill leaves out) and runs gitleaks (a bill field).
func githubPipe() *ir.NormalizedPipeline {
	return &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Jobs: []ir.Job{
		{Name: "ci/deploy", Permissions: map[string]string{"id-token": "write"}, Scripts: []string{"gitleaks detect"}},
		{Name: "ci/build", Scripts: []string{"make"}},
	}}
}

// Annotate sets each job's capabilities from the run's list, every field included, records
// the bill's entries (bill fields only) and the list's names, and runs once per pipeline.
func TestAnnotate(t *testing.T) {
	pipe := githubPipe()
	Annotate(pipe, &configuration.Configuration{})

	type want struct {
		deploy, build []ir.Capability
		bill          []ir.JobCapability
		declared      []string
	}
	w := want{
		deploy:   []ir.Capability{{Name: "secret_detection", Tool: "gitleaks", Evidence: EvidenceCommands}, {Name: "secrets_access", Tool: "oidc", Evidence: EvidenceGithubPermissions}},
		bill:     []ir.JobCapability{{Job: "ci/deploy", Capability: ir.Capability{Name: "secret_detection", Tool: "gitleaks", Evidence: EvidenceCommands}}},
		declared: []string{"secret_detection", "secrets_access"},
	}
	if got := (want{pipe.Jobs[0].Capabilities, pipe.Jobs[1].Capabilities, pipe.BillCapabilities, pipe.DeclaredCapabilities}); !reflect.DeepEqual(got, w) {
		t.Fatalf("got %+v, want %+v", got, w)
	}

	pipe.Jobs[1].Scripts = []string{"vault kv get ci/app"}
	Annotate(pipe, &configuration.Configuration{})
	if got := pipe.Jobs[1].Capabilities; got != nil {
		t.Errorf("a second Annotate recognized again: %+v", got)
	}

	Annotate(nil, nil)
}

// Bill returns the bill's entries, annotating a pipeline no evaluation annotated (a
// --no-controls run) first.
func TestBill(t *testing.T) {
	tests := map[string]struct {
		pipe *ir.NormalizedPipeline
		want []Match
	}{
		"not annotated yet": {
			pipe: githubPipe(),
			want: []Match{{Kind: "secret_detection", Job: "ci/deploy", Tool: "gitleaks", Evidence: EvidenceCommands}},
		},
		"nil pipeline": {},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if got := Bill(tc.pipe, nil); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}
