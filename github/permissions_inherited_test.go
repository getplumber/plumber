package github

import "testing"

// TestPermissionsInherited pins that a job without its own permissions block carries the
// workflow's, flagged as inherited, while a job with its own block is not flagged.
func TestPermissionsInherited(t *testing.T) {
	const workflow = `name: CI
on: push
permissions:
  id-token: write
  contents: read
jobs:
  lint:
    runs-on: ubuntu-latest
    steps: [{run: npm run lint}]
  deploy:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps: [{run: ./deploy.sh}]
`
	jobs, err := parseGitHubWorkflowJobs([]byte(workflow), "ci", ".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"ci/lint": true, "ci/deploy": false}
	for _, j := range jobs {
		if j.Permissions == nil {
			t.Errorf("%s: no permissions", j.Name)
		}
		if got := j.PermissionsInherited; got != want[j.Name] {
			t.Errorf("%s: PermissionsInherited = %v, want %v", j.Name, got, want[j.Name])
		}
	}
}
