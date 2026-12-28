package control

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPipelineIssues(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		issues []Issue
		want   []string
	}{
		{name: "colliding_refs", issues: CollidingRefsIssues(), want: []string{"ISSUE-402"}},
		{name: "debug_trace", issues: DebugTraceIssues(), want: []string{"ISSUE-203"}},
		{name: "unverified_scripts", issues: UnverifiedScriptsIssues(), want: []string{"ISSUE-411"}},
		{name: "docker_in_docker", issues: DockerInDockerIssues(), want: []string{"ISSUE-412", "ISSUE-413"}},
		{name: "weakened_security_jobs", issues: WeakenedSecurityJobsIssues(), want: []string{"ISSUE-410"}},
		{name: "authorized_runners", issues: AuthorizedRunnersIssues(), want: []string{"ISSUE-511", "ISSUE-512"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, issueCodes(tt.issues))
		})
	}
}
