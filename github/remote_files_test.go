package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/getplumber/plumber/internal/repofs"
)

// blobRepo answers the content queries of RemoteFiles from files.
type blobRepo struct {
	files map[string]fakeFile
}

var aliasRe = regexp.MustCompile(`(\w+): object\(expression: \$\w+\)`)

func (n blobRepo) respond(q graphQLRequest) (string, int) {
	repo := map[string]any{}
	for _, m := range aliasRe.FindAllStringSubmatch(q.Query, -1) {
		alias := m[1]
		_, p, _ := strings.Cut(q.Variables[alias].(string), ":")
		if f, ok := n.files[p]; ok {
			b := f.blob()
			b["byteSize"] = len(f.text)
			repo[alias] = b
			continue
		}
		repo[alias] = nil
	}
	body, _ := json.Marshal(map[string]any{"data": map[string]any{"repository": repo, "rateLimit": map[string]any{"cost": 1, "remaining": 4999}}})
	return string(body), 200
}

// treeBody is a trees endpoint answer listing entries ("path mode").
func treeBody(truncated bool, entries ...string) string {
	var tree []map[string]string
	for _, e := range entries {
		p, mode, _ := strings.Cut(e, " ")
		typ := "blob"
		switch mode {
		case "040000":
			typ = "tree"
		case "160000":
			typ = "commit"
		}
		tree = append(tree, map[string]string{"path": p, "mode": mode, "type": typ})
	}
	body, _ := json.Marshal(map[string]any{"sha": "t", "tree": tree, "truncated": truncated})
	return string(body)
}

func TestRemoteFilesList(t *testing.T) {
	cases := []struct {
		name        string
		rev         string
		routes      map[string]string
		wantEntries []string
		wantErr     string
		wantPaths   []string
	}{
		{
			name: "one request lists the repository, modes mapped, submodules left out",
			rev:  "abc123",
			routes: map[string]string{"/repos/o/r/git/trees/abc123": treeBody(false,
				"mise.toml 100644", "svc 040000", "svc/mise-tasks 040000", "svc/mise-tasks/build 100755",
				"link 120000", "sub 160000", "node_modules 040000", "node_modules/x.toml 100644")},
			wantEntries: []string{
				"link Lrwxrwxrwx", "mise.toml -rw-r--r--", "node_modules drwxr-xr-x", "node_modules/x.toml -rw-r--r--",
				"svc drwxr-xr-x", "svc/mise-tasks drwxr-xr-x", "svc/mise-tasks/build -rwxr-xr-x",
			},
			wantPaths: []string{"/repos/o/r/git/trees/abc123"},
		},
		{
			name:        "a refs/heads expression is read by its branch name",
			rev:         "refs/heads/feature/x",
			routes:      map[string]string{"/repos/o/r/git/trees/feature/x": treeBody(false, "mise.toml 100644")},
			wantEntries: []string{"mise.toml -rw-r--r--"},
			wantPaths:   []string{"/repos/o/r/git/trees/feature/x"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			paths := restRecorder(t, tc.routes)
			gql, queries := stubbedGraphQL(t, blobRepo{}.respond)
			swapScannedRepoGraphQL(t, gql, nil)
			r, err := NewRemoteFiles("", "o", "r", tc.rev)
			if err != nil {
				t.Fatal(err)
			}
			entries, err := r.List(context.Background())
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("List error = %v, want %q", err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatalf("List: %v", err)
			}
			var got []string
			for _, e := range entries {
				got = append(got, e.Path+" "+e.Mode.String())
			}
			sort.Strings(got)
			if !reflect.DeepEqual(got, tc.wantEntries) {
				t.Errorf("entries =\n%v\nwant\n%v", got, tc.wantEntries)
			}
			if !reflect.DeepEqual(*paths, tc.wantPaths) {
				t.Errorf("REST paths = %v, want %v", *paths, tc.wantPaths)
			}
			if len(*queries) != 0 {
				t.Errorf("%d GraphQL queries, want none for the listing", len(*queries))
			}
		})
	}
}

func TestRemoteFilesRead(t *testing.T) {
	restRecorder(t, nil)
	repo := blobRepo{files: map[string]fakeFile{
		"mise.toml": {text: "[tools]\n"},
		"link":      {text: "svc/mise.toml", mode: 0o120000},
		"bin.toml":  {text: "x", binary: true},
		"huge.toml": {text: strings.Repeat("a", maxBlobBytes+1)},
	}}
	files := []string{"mise.toml", "link", "bin.toml", "huge.toml", "gone.toml"}
	for i := range readAliases {
		p := "many/" + strings.Repeat("x", i+1)
		repo.files[p] = fakeFile{text: p}
		files = append(files, p)
	}
	gql, queries := stubbedGraphQL(t, repo.respond)
	swapScannedRepoGraphQL(t, gql, nil)
	r, err := NewRemoteFiles("", "o", "r", "abc123")
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Read(context.Background(), files)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if len(*queries) != 2 {
		t.Errorf("%d queries for %d files, want 2", len(*queries), len(files))
	}
	check := []struct {
		path    string
		want    repofs.Blob
		wantErr string
	}{
		{path: "mise.toml", want: repofs.Blob{Data: []byte("[tools]\n"), Size: 8}},
		{path: "link", want: repofs.Blob{Data: []byte("svc/mise.toml"), Size: 13}},
		{path: "bin.toml", wantErr: "binary file"},
		{path: "huge.toml", want: repofs.Blob{Size: maxBlobBytes + 1}},
	}
	for _, c := range check {
		b, ok := got[c.path]
		switch {
		case !ok:
			t.Errorf("%s: not returned", c.path)
		case c.wantErr != "":
			if b.Err == nil || !strings.Contains(b.Err.Error(), c.wantErr) {
				t.Errorf("%s: err = %v, want %q", c.path, b.Err, c.wantErr)
			}
		case !reflect.DeepEqual(b, c.want):
			t.Errorf("%s = %+v, want %+v", c.path, b, c.want)
		}
	}
	if _, ok := got["gone.toml"]; ok {
		t.Errorf("gone.toml returned, want it left out")
	}
}

// TestRemoteFilesFS: the listing serves repofs, whose symlink resolution
// reads the link targets Read returned.
func TestRemoteFilesFS(t *testing.T) {
	restRecorder(t, map[string]string{"/repos/o/r/git/trees/HEAD": treeBody(false,
		"svc 040000", "svc/mise.toml 100644", "link 120000")})
	repo := blobRepo{files: map[string]fakeFile{
		"svc/mise.toml": {text: "x"},
		"link":          {text: "svc", mode: 0o120000},
	}}
	gql, _ := stubbedGraphQL(t, repo.respond)
	swapScannedRepoGraphQL(t, gql, nil)
	r, err := NewRemoteFiles("", "o", "r", "")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := r.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	f := repofs.New(entries)
	if err := f.Fetch(context.Background(), r, f.Paths(func(string, fs.FileMode) bool { return true })); err != nil {
		t.Fatal(err)
	}
	got, err := f.Resolve("link/mise.toml")
	if err != nil || got != "svc/mise.toml" {
		t.Errorf("Resolve = %q, %v; want svc/mise.toml", got, err)
	}
}

// TestScanGitHubWorkflowsRemote_RemoteRev: the workflows are read at a
// commit, and the pipeline carries its oid (an annotated tag's target),
// so the mise files are read at the same commit.
func TestScanGitHubWorkflowsRemote_RemoteRev(t *testing.T) {
	cases := []struct {
		name string
		repo gitRepo
		ref  string
		want string
	}{
		{
			name: "a branch is read at its commit",
			repo: gitRepo{refs: []string{"refs/heads/main"}, commits: map[string]string{"refs/heads/main": "c0ffee"}},
			ref:  "main",
			want: "c0ffee",
		},
		{
			name: "an annotated tag is read at the commit it points at",
			repo: gitRepo{refs: []string{"refs/tags/v1"}, tags: map[string]string{"refs/tags/v1": "beef01"}},
			ref:  "v1",
			want: "beef01",
		},
		{
			name: "no oid known: the expression the workflows were read at",
			repo: gitRepo{refs: []string{"refs/heads/main"}},
			ref:  "main",
			want: "refs/heads/main",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.repo.files = map[string]fakeFile{".github/workflows/ci.yml": {text: probeWorkflow}}
			swapGitRepo(t, tc.repo)
			restRecorder(t, nil)
			pipeline, _, err := ScanGitHubWorkflowsRemote("", "owner", "repo", tc.ref, false, false, nil)
			if err != nil {
				t.Fatalf("ScanGitHubWorkflowsRemote: %v", err)
			}
			if pipeline.RemoteRev != tc.want {
				t.Errorf("RemoteRev = %q, want %q", pipeline.RemoteRev, tc.want)
			}
		})
	}
}

// TestRemoteFilesListErrors: an empty repository lists nothing, a
// truncated tree is repofs.ErrTooLarge, any other failure stops the read.
func TestRemoteFilesListErrors(t *testing.T) {
	cases := []struct {
		name        string
		status      int
		body        string
		wantErr     string
		wantTooBig  bool
		wantEntries int
	}{
		{name: "an empty repository (409) has no entry", status: 409, body: `{"message":"Git Repository is empty."}`},
		{name: "a truncated tree is too large", status: 200, body: treeBody(true, "mise.toml 100644"), wantErr: "cannot list the tree", wantTooBig: true},
		{name: "a server error stops the read", status: 500, body: `{"message":"boom"}`, wantErr: "list the tree of o/r"},
		{name: "an unreadable mode is left out", status: 200, body: `{"tree":[{"path":"a","mode":"zz"},{"path":"b","mode":"100644"}]}`, wantEntries: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)
			swapRESTClient(t, srv)
			gql, _ := stubbedGraphQL(t, blobRepo{}.respond)
			swapScannedRepoGraphQL(t, gql, nil)
			r, err := NewRemoteFiles("", "o", "r", "abc")
			if err != nil {
				t.Fatal(err)
			}
			entries, err := r.List(context.Background())
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("List error = %v, want %q", err, tc.wantErr)
				}
				if errors.Is(err, repofs.ErrTooLarge) != tc.wantTooBig {
					t.Errorf("errors.Is(err, ErrTooLarge) = %v, want %v", !tc.wantTooBig, tc.wantTooBig)
				}
				return
			}
			if err != nil || len(entries) != tc.wantEntries {
				t.Errorf("List = %v, %v; want %d entries", entries, err, tc.wantEntries)
			}
		})
	}
}

// TestRemoteFilesReadFallbacks: a file GraphQL does not give exactly is
// read over the git blobs API, files between 1 and 2 MiB included (the
// contents API gives no content past 1 MiB); an alias error, a failed REST
// read or bytes that do not hash to the oid are the file's error; a failed
// query fails the read.
func TestRemoteFilesReadFallbacks(t *testing.T) {
	t.Run("per file", func(t *testing.T) {
		big := strings.Repeat("a = 1\n", (3<<20)/(2*6))
		repo := blobRepo{files: map[string]fakeFile{
			"served.toml": {text: "real\n", served: "mangled\n"},
			"trunc.toml":  {text: "whole\n", truncated: true},
			"big.lock":    {text: big, truncated: true},
			"wrong.toml":  {text: "right\n", served: "mangled\n"},
		}}
		gql, _ := stubbedGraphQL(t, func(q graphQLRequest) (string, int) {
			body, status := repo.respond(q)
			if strings.Contains(q.Query, "f2:") {
				// f2 (failed.toml) gets an error of its own.
				body = strings.TrimSuffix(body, "}") + `,"errors":[{"path":["repository","f2"],"message":"boom"}]}`
			}
			return body, status
		})
		swapScannedRepoGraphQL(t, gql, nil)
		gitBlob := func(text string) string {
			return `{"content":"` + base64.StdEncoding.EncodeToString([]byte(text)) + `","encoding":"base64"}`
		}
		paths := restRecorder(t, map[string]string{
			"/repos/o/r/git/blobs/" + gitBlobOID("real\n"):  gitBlob("real\n"),
			"/repos/o/r/git/blobs/" + gitBlobOID(big):       gitBlob(big),
			"/repos/o/r/git/blobs/" + gitBlobOID("right\n"): gitBlob("not right\n"),
		})
		r, err := NewRemoteFiles("", "o", "r", "abc")
		if err != nil {
			t.Fatal(err)
		}
		got, err := r.Read(context.Background(), []string{"served.toml", "trunc.toml", "failed.toml", "big.lock", "wrong.toml"})
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
		if b := got["served.toml"]; string(b.Data) != "real\n" || b.Err != nil {
			t.Errorf("served.toml = %+v, want the REST content", b)
		}
		if b := got["trunc.toml"]; b.Err == nil {
			t.Errorf("trunc.toml = %+v, want the failed REST read as its error", b)
		}
		if b := got["failed.toml"]; b.Err == nil || !strings.Contains(b.Err.Error(), "boom") {
			t.Errorf("failed.toml = %+v, want the alias error", b)
		}
		if b := got["big.lock"]; b.Err != nil || len(b.Data) != len(big) || b.Size != int64(len(big)) {
			t.Errorf("big.lock: %d bytes, size %d, err %v; want the %d bytes of the git blob", len(b.Data), b.Size, b.Err, len(big))
		}
		if b := got["wrong.toml"]; b.Err == nil || !strings.Contains(b.Err.Error(), "does not match blob") {
			t.Errorf("wrong.toml = %+v, want a content mismatch error", b)
		}
		want := []string{
			"/repos/o/r/git/blobs/" + gitBlobOID("real\n"),
			"/repos/o/r/git/blobs/" + gitBlobOID("whole\n"),
			"/repos/o/r/git/blobs/" + gitBlobOID(big),
			"/repos/o/r/git/blobs/" + gitBlobOID("right\n"),
		}
		if !reflect.DeepEqual(*paths, want) {
			t.Errorf("REST paths = %v, want %v", *paths, want)
		}
	})
	t.Run("a failed query fails the read", func(t *testing.T) {
		gql, _ := stubbedGraphQL(t, func(graphQLRequest) (string, int) {
			return `{"errors":[{"message":"rate limited"}]}`, 200
		})
		swapScannedRepoGraphQL(t, gql, nil)
		restRecorder(t, nil)
		r, err := NewRemoteFiles("", "o", "r", "abc")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Read(context.Background(), []string{"mise.toml"}); err == nil {
			t.Errorf("Read error = nil, want the query error")
		}
	})
}
