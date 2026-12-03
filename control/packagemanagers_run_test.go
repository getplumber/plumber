package control

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/getplumber/plumber/configuration"
	githubpkg "github.com/getplumber/plumber/github"
	"github.com/getplumber/plumber/gitlab"
	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/internal/repofs"
	"github.com/getplumber/plumber/packagemanager/mise"
)

// writeMiseFiles writes files (repository path -> content) under root.
func writeMiseFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// readErrorPaths returns the files a *mise.ReadError names, nil for any
// other error.
func readErrorPaths(err error) []string {
	readErr, ok := errors.AsType[*mise.ReadError](err)
	if !ok {
		return nil
	}
	var out []string
	for _, f := range readErr.Files {
		out = append(out, f.Path)
	}
	return out
}

func miseLockfileOn() *configuration.MiseConfig {
	return &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{}}
}

// memRepo is a remote repository held in memory (path -> content). It
// records the listings and reads it serves.
type memRepo struct {
	files        map[string]string
	lists, reads int
}

func (m *memRepo) List(context.Context) ([]repofs.Entry, error) {
	m.lists++
	var out []repofs.Entry
	for p := range m.files {
		out = append(out, repofs.Entry{Path: p, Mode: 0o644})
	}
	return out, nil
}

func (m *memRepo) Read(_ context.Context, paths []string) (map[string]repofs.Blob, error) {
	m.reads++
	out := map[string]repofs.Blob{}
	for _, p := range paths {
		if c, ok := m.files[p]; ok {
			out[p] = repofs.Blob{Data: []byte(c)}
		}
	}
	return out, nil
}

// swapGitLabRemote serves repo as the remote GitLab project and returns
// the refs it was opened at.
func swapGitLabRemote(t *testing.T, repo *memRepo) *[]string {
	t.Helper()
	var refs []string
	orig := newGitLabRemoteFiles
	newGitLabRemoteFiles = func(_ *configuration.Configuration, ref string) (repofs.Source, error) {
		refs = append(refs, ref)
		return repo, nil
	}
	t.Cleanup(func() { newGitLabRemoteFiles = orig })
	return &refs
}

// TestRunRegoEngine_Mise drives the GitLab engine entry point: a checkout
// at the analyzed ref is read from disk, where an unreadable mise file
// stops the run; a checkout at another ref is not read, the project is
// read through the API at the analyzed ref instead.
func TestRunRegoEngine_Mise(t *testing.T) {
	cases := []struct {
		name        string
		files       map[string]string
		remote      map[string]string
		branch      string
		wantErr     []string
		wantScanned bool
		wantRefs    []string
	}{
		{
			name:    "an unreadable mise file stops the run",
			files:   map[string]string{"mise.toml": "[tools"},
			wantErr: []string{"mise.toml"},
		},
		{
			name:        "a readable checkout is scanned",
			files:       map[string]string{"mise.toml": "[tools]\nnode = \"24\"\n"},
			wantScanned: true,
		},
		{
			name:        "a checkout at another ref than --branch is not read: the remote project is, at that ref",
			files:       map[string]string{"mise.toml": "[tools"},
			remote:      map[string]string{"mise.toml": "[tools]\nnode = \"24\"\n"},
			branch:      "feature",
			wantScanned: true,
			wantRefs:    []string{"feature"},
		},
		{
			name:     "an unreadable remote mise file stops the run too",
			remote:   map[string]string{"svc/mise.toml": "[tools"},
			branch:   "feature",
			wantErr:  []string{"svc/mise.toml"},
			wantRefs: []string{"feature"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeMiseFiles(t, root, tc.files)
			refs := swapGitLabRemote(t, &memRepo{files: tc.remote})
			conf := &configuration.Configuration{
				ProjectPath:    "grp/app",
				Branch:         tc.branch,
				IsLocalProject: true,
				GitRepoRoot:    root,
				PlumberConfig:  &configuration.PlumberConfig{Version: "2.0", GitLab: &configuration.ProviderConfig{}, Mise: miseLockfileOn()},
			}
			result := &AnalysisResult{CiValid: true, AnalyzeBranch: tc.branch}
			findings, err := runRegoEngine(logrus.NewEntry(logrus.New()), conf, &gitlab.Project{DefaultBranch: "main"}, nil, nil, nil, nil, nil, nil, nil, result)
			if !reflect.DeepEqual(*refs, tc.wantRefs) {
				t.Errorf("remote read at %v, want %v", *refs, tc.wantRefs)
			}
			if got := readErrorPaths(err); !reflect.DeepEqual(got, tc.wantErr) {
				t.Fatalf("unreadable files = %v (err %v), want %v", got, err, tc.wantErr)
			}
			if tc.wantErr != nil {
				if findings != nil {
					t.Errorf("findings = %v, want none when the run stops", findings)
				}
				return
			}
			if got := result.Pipeline.MiseOrNil() != nil; got != tc.wantScanned {
				t.Errorf("scanned = %v, want %v", got, tc.wantScanned)
			}
		})
	}
}

// TestRunGitHubAnalysis_Mise drives a local GitHub run: an unreadable mise
// file stops it with no result, and a readable config reaches the
// policies.
func TestRunGitHubAnalysis_Mise(t *testing.T) {
	cases := []struct {
		name     string
		files    map[string]string
		wantErr  []string
		wantCode string
	}{
		{
			name:    "an unreadable mise file stops the run",
			files:   map[string]string{"mise.toml": "[tools", "svc/mise.lock": "[tools", "svc/mise.toml": "[tools]\nnode = \"24\"\n"},
			wantErr: []string{"mise.toml", "svc/mise.lock"},
		},
		{
			name:     "a config without its lockfile reaches the policies",
			files:    map[string]string{"mise.toml": "[tools]\nnode = \"24\"\n"},
			wantCode: "ISSUE-1001",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := writeMinimalGitHubWorkflowRow62(t)
			writeMiseFiles(t, root, tc.files)
			conf := &configuration.Configuration{
				ProjectPath:   "owner/repo",
				Branch:        "main",
				GitRepoRoot:   root,
				PlumberConfig: &configuration.PlumberConfig{Version: "2.0", GitHub: &configuration.ProviderConfig{}, Mise: miseLockfileOn()},
			}
			result, err := RunGitHubAnalysis(conf)
			if got := readErrorPaths(err); !reflect.DeepEqual(got, tc.wantErr) {
				t.Fatalf("unreadable files = %v (err %v), want %v", got, err, tc.wantErr)
			}
			if tc.wantErr != nil {
				if result != nil {
					t.Errorf("result = %+v, want nil when the run stops", result)
				}
				return
			}
			found := false
			for _, f := range result.Findings {
				if f.Code == tc.wantCode && f.File == "mise.toml" {
					found = true
				}
			}
			if !found {
				t.Errorf("findings = %v, want %s on mise.toml", result.Findings, tc.wantCode)
			}
		})
	}
}

// TestRunGitHubAnalysisRemote_Mise drives a remote GitHub run: the mise
// files are read through the API at the commit the workflows were read
// at, with one listing and one batched read, and reach the policies; an
// unreadable one stops the run.
func TestRunGitHubAnalysisRemote_Mise(t *testing.T) {
	cases := []struct {
		name      string
		remote    map[string]string
		remoteRev string
		wantErr   []string
		wantCode  string
		wantRev   string
	}{
		{
			name:      "a config without its lockfile reaches the policies",
			remote:    map[string]string{"mise.toml": "[tools]\nnode = \"24\"\n", "README.md": "x"},
			remoteRev: "0123abcd",
			wantCode:  "ISSUE-1001",
			wantRev:   "0123abcd",
		},
		{
			name:    "an unreadable mise file stops the run",
			remote:  map[string]string{"mise.toml": "[tools"},
			wantErr: []string{"mise.toml"},
			wantRev: "feature-x",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			swapRemoteScan(t, func(host, owner, repo, ref string, enrich, scanMutableExec bool, progressFn githubpkg.ProgressFunc) (*ir.NormalizedPipeline, []error, error) {
				p, errs, err := remoteScanStub(host, owner, repo, ref, enrich, scanMutableExec, progressFn)
				p.RemoteRev = tc.remoteRev
				return p, errs, err
			})
			repo := &memRepo{files: tc.remote}
			var revs []string
			orig := newGitHubRemoteFiles
			newGitHubRemoteFiles = func(_, _, _, rev string) (repofs.Source, error) {
				revs = append(revs, rev)
				return repo, nil
			}
			t.Cleanup(func() { newGitHubRemoteFiles = orig })
			conf := &configuration.Configuration{
				ProjectPath:   "owner/repo",
				PlumberConfig: &configuration.PlumberConfig{Version: "2.0", GitHub: &configuration.ProviderConfig{}, Mise: miseLockfileOn()},
			}
			result, err := RunGitHubAnalysisRemote(conf, "owner", "repo", "feature-x")
			if got := readErrorPaths(err); !reflect.DeepEqual(got, tc.wantErr) {
				t.Fatalf("unreadable files = %v (err %v), want %v", got, err, tc.wantErr)
			}
			if !reflect.DeepEqual(revs, []string{tc.wantRev}) {
				t.Errorf("remote read at %v, want [%s]", revs, tc.wantRev)
			}
			if repo.lists != 1 || repo.reads != 1 {
				t.Errorf("%d listings and %d reads, want 1 and 1", repo.lists, repo.reads)
			}
			if tc.wantErr != nil {
				return
			}
			found := false
			for _, f := range result.Findings {
				if f.Code == tc.wantCode && f.File == "mise.toml" {
					found = true
				}
			}
			if !found {
				t.Errorf("findings = %v, want %s on mise.toml", result.Findings, tc.wantCode)
			}
		})
	}
}

// TestReEvaluateForConfig_Mise is the per-policy side of platform mode: a
// policy is evaluated over the scan the run already made. A policy that
// turns mise on over a run whose mise files were never read must report
// mise-en-place not evaluated, never a pass; one whose data was read is
// judged on it.
func TestReEvaluateForConfig_Mise(t *testing.T) {
	scanned := &ir.MiseScan{Configs: []ir.MiseConfig{{
		Path:     "mise.toml",
		Lockfile: ir.MiseLockfile{Path: "mise.lock"},
		Tools:    []ir.MiseTool{{Name: "node", Request: "24"}},
	}}}
	cases := []struct {
		name       string
		provider   string
		scan       *ir.MiseScan
		policy     *configuration.MiseConfig
		wantReason string
		wantCode   string
	}{
		{
			name:       "GitLab: mise files never read, the policy turns mise on",
			provider:   configuration.ProviderGitLab,
			policy:     miseLockfileOn(),
			wantReason: ReasonLaneNotCollected,
		},
		{
			name:       "GitHub: mise files never read, the policy turns mise on",
			provider:   configuration.ProviderGitHub,
			policy:     miseLockfileOn(),
			wantReason: ReasonLaneNotCollected,
		},
		{
			name:     "GitLab: the scan was read, the policy is judged on it",
			provider: configuration.ProviderGitLab,
			scan:     scanned,
			policy:   miseLockfileOn(),
			wantCode: "ISSUE-1001",
		},
		{
			name:       "the policy's mise block turns no check on",
			provider:   configuration.ProviderGitHub,
			scan:       scanned,
			policy:     &configuration.MiseConfig{},
			wantReason: ReasonConfigRequired,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pipeline := &ir.NormalizedPipeline{Provider: ir.Provider(tc.provider), ProjectPath: "grp/app", Mise: tc.scan}
			result := &AnalysisResult{CiValid: true}
			policy := &configuration.PlumberConfig{Version: "2.0", Mise: tc.policy}
			if tc.provider == configuration.ProviderGitLab {
				result.Pipeline = pipeline
				policy.GitLab = &configuration.ProviderConfig{}
			} else {
				result.GitHubPipeline = pipeline
				policy.GitHub = &configuration.ProviderConfig{}
			}
			conf := &configuration.Configuration{PlumberConfig: &configuration.PlumberConfig{Version: "2.0"}}
			scoped, _, ok := ReEvaluateForConfig(result, conf, tc.provider, policy)
			if !ok {
				t.Fatal("a result carrying a pipeline must be re-evaluable")
			}
			if got := scoped.NotEvaluable[controlMiseEnPlace]; got != tc.wantReason {
				t.Errorf("mise-en-place not evaluable = %q, want %q", got, tc.wantReason)
			}
			var codes []string
			for _, f := range scoped.Findings {
				if strings.HasPrefix(f.Code, "ISSUE-10") {
					codes = append(codes, f.Code)
				}
			}
			var want []string
			if tc.wantCode != "" {
				want = []string{tc.wantCode}
			}
			if !reflect.DeepEqual(codes, want) {
				t.Errorf("mise findings = %v, want %v", codes, want)
			}
		})
	}
}

// errRepo is a remote repository whose listing or reads fail with err.
type errRepo struct {
	listErr, readErr error
	files            []repofs.Entry
}

func (e errRepo) List(context.Context) ([]repofs.Entry, error) { return e.files, e.listErr }
func (e errRepo) Read(context.Context, []string) (map[string]repofs.Blob, error) {
	return nil, e.readErr
}

// TestScanPackageManagers_RemoteFailures: a remote that cannot be opened,
// listed or read stops the run; one too large to read leaves mise-en-place
// not evaluated (collection_failed) and the run degraded, and every other
// control still reports.
func TestScanPackageManagers_RemoteFailures(t *testing.T) {
	tooLarge := fmt.Errorf("%w: GitHub cannot list the tree", repofs.ErrTooLarge)
	cases := []struct {
		name        string
		open        func() (repofs.Source, error)
		wantErr     string
		wantNotRead bool
	}{
		{name: "the remote cannot be opened", open: func() (repofs.Source, error) { return nil, errors.New("no token") }, wantErr: "read the mise files: no token"},
		{name: "the listing fails", open: func() (repofs.Source, error) { return errRepo{listErr: errors.New("502")}, nil }, wantErr: "read the mise files: 502"},
		{name: "the reads fail", open: func() (repofs.Source, error) {
			return errRepo{readErr: errors.New("rate limited"), files: []repofs.Entry{{Path: "mise.toml", Mode: 0o644}}}, nil
		}, wantErr: "read the mise files: rate limited"},
		{name: "too large to read", open: func() (repofs.Source, error) { return errRepo{listErr: tooLarge}, nil }, wantNotRead: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &ir.NormalizedPipeline{}
			conf := &configuration.Configuration{PlumberConfig: &configuration.PlumberConfig{Mise: miseLockfileOn()}}
			err := scanPackageManagers(p, conf, packageSource{remote: tc.open})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("error = %v, want none", err)
			}
			if p.Mise != nil || (p.MiseNotRead != "") != tc.wantNotRead {
				t.Errorf("Mise = %v, MiseNotRead = %q; want no scan and a reason", p.Mise, p.MiseNotRead)
			}
		})
	}
}

// TestRunGitHubAnalysisRemote_MiseTooLarge: a repository too large to
// read remotely is reported, mise-en-place not evaluated, the run
// degraded.
func TestRunGitHubAnalysisRemote_MiseTooLarge(t *testing.T) {
	swapRemoteScan(t, remoteScanStub)
	orig := newGitHubRemoteFiles
	newGitHubRemoteFiles = func(string, string, string, string) (repofs.Source, error) {
		return errRepo{listErr: fmt.Errorf("%w: GitHub cannot list the tree", repofs.ErrTooLarge)}, nil
	}
	t.Cleanup(func() { newGitHubRemoteFiles = orig })
	conf := &configuration.Configuration{
		ProjectPath:   "owner/repo",
		PlumberConfig: &configuration.PlumberConfig{Version: "2.0", GitHub: &configuration.ProviderConfig{}, Mise: miseLockfileOn()},
	}
	result, err := RunGitHubAnalysisRemote(conf, "owner", "repo", "main")
	if err != nil {
		t.Fatalf("RunGitHubAnalysisRemote: %v", err)
	}
	if got := result.NotEvaluable[controlMiseEnPlace]; got != ReasonCollectionFailed {
		t.Errorf("mise-en-place not evaluable = %q, want %q", got, ReasonCollectionFailed)
	}
	if !result.DataCollectionDegraded || !strings.Contains(strings.Join(result.DegradedReasons, "\n"), "mise files were not read") {
		t.Errorf("degraded = %v %v, want the mise reason", result.DataCollectionDegraded, result.DegradedReasons)
	}
}

func TestGitlabMiseRef(t *testing.T) {
	project := &gitlab.Project{DefaultBranch: "main", LatestHeadCommitSha: "aaa"}
	cases := []struct {
		name   string
		result *AnalysisResult
		want   string
	}{
		{name: "the analyzed commit", result: &AnalysisResult{HeadCommitSha: "bbb", AnalyzeBranch: "feature"}, want: "bbb"},
		{name: "the default branch at its commit", result: &AnalysisResult{HeadCommitSha: "aaa", AnalyzeBranch: "main"}, want: "aaa"},
		{name: "a branch whose head could not be fetched is read by name", result: &AnalysisResult{HeadCommitSha: "aaa", AnalyzeBranch: "feature"}, want: "feature"},
		{name: "no commit known: the analyzed branch", result: &AnalysisResult{HeadCommitSha: "HEAD", AnalyzeBranch: "feature"}, want: "feature"},
		{name: "nothing known: the default branch", result: &AnalysisResult{}, want: "main"},
		{name: "no result: the default branch", want: "main"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := gitlabMiseRef(project, tc.result); got != tc.want {
				t.Errorf("gitlabMiseRef = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestRunAnalysis_MiseWithoutCI: a GitLab run that stops early, before the
// mise files are read, reports mise-en-place not evaluated, never passed:
// a project without a CI file (limited analysis), and a network failure
// while fetching the project, its pipeline configuration or its pipeline
// variables (degraded run).
func TestRunAnalysis_MiseWithoutCI(t *testing.T) {
	cases := []struct {
		name         string
		recorder     *gitlabRecorder
		wantMissing  bool
		wantDegraded bool
		// wantReason pins which early return the run took.
		wantReason string
	}{
		{name: "no CI file", recorder: &gitlabRecorder{noCI: true}, wantMissing: true},
		{name: "project fetch fails", recorder: &gitlabRecorder{resetOn: "GET /api/v4/projects/:id"}, wantDegraded: true, wantReason: "project information could not be fetched"},
		// Origin collection turns a failed CI read into a limited analysis
		// and never returns a network error, so the run's own "pipeline
		// configuration could not be fetched" return is not reached.
		{name: "CI file read fails", recorder: &gitlabRecorder{resetOn: "GET /api/v4/projects/:id/repository/files/:file/raw"}, wantDegraded: true, wantReason: "connection reset by peer"},
		{name: "pipeline image collection fails", recorder: &gitlabRecorder{resetOn: "POST /api/graphql getProjectGroupsVariables"}, wantDegraded: true, wantReason: "pipeline image/variable data could not be fetched"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.recorder.sha = "0123456789abcdef0123456789abcdef01234567"
			srv := httptest.NewServer(tc.recorder)
			defer srv.Close()
			conf := configuration.NewDefaultConfiguration()
			conf.GitlabURL = srv.URL
			conf.GitlabToken = "glpat-mise"
			conf.ProjectPath = testProjectPath
			conf.HTTPClientTimeout = 10 * time.Second
			conf.GitlabRetryMaxRetries = 0
			conf.PlumberConfig = &configuration.PlumberConfig{Version: "2.0", GitLab: &configuration.ProviderConfig{}, Mise: miseLockfileOn()}

			result, err := RunAnalysis(conf)
			if err != nil {
				t.Fatalf("RunAnalysis: %v", err)
			}
			if result.CiMissing != tc.wantMissing || result.DataCollectionDegraded != tc.wantDegraded {
				t.Fatalf("CiMissing = %v, DataCollectionDegraded = %v (%v); want %v, %v",
					result.CiMissing, result.DataCollectionDegraded, result.DegradedReasons, tc.wantMissing, tc.wantDegraded)
			}
			if tc.wantReason != "" && !slices.ContainsFunc(result.DegradedReasons, func(r string) bool { return strings.Contains(r, tc.wantReason) }) {
				t.Errorf("DegradedReasons = %q, want one containing %q", result.DegradedReasons, tc.wantReason)
			}
			if got := result.NotEvaluable[controlMiseEnPlace]; got != ReasonLaneNotCollected {
				t.Errorf("mise-en-place not evaluable = %q, want %q", got, ReasonLaneNotCollected)
			}
		})
	}
}
