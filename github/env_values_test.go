package github

import (
	"reflect"
	"testing"
)

// TestEnvValues pins that a job keeps every env value of the workflow, the job and its steps,
// in that order: a secret one step reads under a name a later step reuses survives in
// EnvValues, while Variables keeps only the last value of the name.
func TestEnvValues(t *testing.T) {
	const workflow = `name: CI
on: push
env:
  REGION: eu
jobs:
  deploy:
    runs-on: ubuntu-latest
    env:
      TOKEN: ${{ secrets.JOB_TOKEN }}
    container:
      image: node:20
      env:
        NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
    services:
      redis:
        image: redis:7
        env:
          REDIS_PASSWORD: ${{ secrets.REDIS_PASSWORD }}
      db:
        image: postgres:16
        env:
          POSTGRES_PASSWORD: ${{ secrets.DB_PASSWORD }}
    steps:
      - env:
          TOKEN: ${{ secrets.DEPLOY_KEY }}
        run: ./deploy.sh
      - env:
          TOKEN: ${{ github.token }}
        run: gh release create
`
	jobs, err := parseGitHubWorkflowJobs([]byte(workflow), "ci", ".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	type want struct {
		envValues []string
		variables map[string]string
	}
	var got want
	for _, j := range jobs {
		if j.Name == "ci/deploy" {
			got = want{j.EnvValues, j.Variables}
		}
	}
	w := want{
		envValues: []string{
			"eu", "${{ secrets.JOB_TOKEN }}", "${{ secrets.NPM_TOKEN }}", "${{ secrets.DB_PASSWORD }}",
			"${{ secrets.REDIS_PASSWORD }}", "${{ secrets.DEPLOY_KEY }}", "${{ github.token }}",
		},
		variables: map[string]string{"REGION": "eu", "TOKEN": "${{ github.token }}"},
	}
	if !reflect.DeepEqual(got, w) {
		t.Errorf("got %+v, want %+v", got, w)
	}
}

// A service's registry password is kept for the github_expressions subject, services sorted
// by name; a service without credentials, and the container's own password, are not listed.
func TestServicePasswords(t *testing.T) {
	const workflow = `name: CI
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    container:
      image: ghcr.io/org/app:1
      credentials: {username: bot, password: "${{ secrets.APP_PW }}"}
    services:
      registry-cache:
        image: ghcr.io/org/cache:latest
        credentials:
          username: bot
          password: ${{ secrets.REGISTRY_PW }}
      db:
        image: postgres:16
      api:
        image: ghcr.io/org/api:2
        credentials: {username: bot, password: "${{ secrets.API_PW }}"}
    steps: [{run: make}]
  plain:
    runs-on: ubuntu-latest
    steps: [{run: make}]
`
	jobs, err := parseGitHubWorkflowJobs([]byte(workflow), "ci", ".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, j := range jobs {
		got[j.Name] = j.ServicePasswords
	}
	want := map[string][]string{
		"ci/deploy": {"${{ secrets.API_PW }}", "${{ secrets.REGISTRY_PW }}"},
		"ci/plain":  nil,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
