package gitlab

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/internal/repofs"
)

// remoteProject serves the tree listing (keyset pages of pageSize), the
// blobs GraphQL query and the raw file endpoint of project g/p from
// files; blobsDown makes the GraphQL query fail.
type remoteProject struct {
	files     map[string]string // path -> content
	modes     map[string]string // path -> git mode, default 100644
	pageSize  int
	blobsDown bool
	empty     bool // the repository has no commit: the tree is a 404
	treeDown  bool // the tree endpoint answers 500
	rawDown   bool // the raw and metadata endpoints answer 500

	treeCalls, gqlCalls, metaCalls, rawCalls int
	// textAsked lists the paths whose text a blobs query asked for.
	textAsked []string
}

func (p *remoteProject) server(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		esc := r.URL.EscapedPath()
		switch {
		case esc == "/api/v4/projects/g%2Fp/repository/tree":
			p.treeCalls++
			switch {
			case p.empty:
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"message":"404 Tree Not Found"}`))
				return
			case p.treeDown:
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			p.tree(t, w, r)
		case r.URL.Path == "/api/graphql":
			p.gqlCalls++
			p.blobs(t, w, r)
		case strings.HasPrefix(esc, "/api/v4/projects/g%2Fp/repository/files/"):
			raw := strings.HasSuffix(esc, "/raw")
			if raw {
				p.rawCalls++
			} else {
				p.metaCalls++
			}
			if p.rawDown {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			name, _ := url.PathUnescape(strings.TrimSuffix(strings.TrimPrefix(esc, "/api/v4/projects/g%2Fp/repository/files/"), "/raw"))
			c, ok := p.files[name]
			if !ok {
				http.NotFound(w, r)
				return
			}
			if !raw {
				w.Header().Set("X-Gitlab-Size", strconv.Itoa(len(c)))
				return
			}
			_, _ = w.Write([]byte(c))
		default:
			t.Errorf("unexpected request %s", esc)
			http.NotFound(w, r)
		}
	}))
}

// entries lists every file and directory, sorted, as GitLab's recursive
// tree does.
func (p *remoteProject) entries() []map[string]string {
	seen := map[string]bool{}
	var out []map[string]string
	for f := range p.files {
		parts := strings.Split(f, "/")
		for i := 1; i < len(parts); i++ {
			d := strings.Join(parts[:i], "/")
			if !seen[d] {
				seen[d] = true
				out = append(out, map[string]string{"path": d, "type": "tree", "mode": "040000"})
			}
		}
		mode := p.modes[f]
		if mode == "" {
			mode = "100644"
		}
		out = append(out, map[string]string{"path": f, "type": "blob", "mode": mode})
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["path"] < out[j]["path"] })
	return out
}

func (p *remoteProject) tree(t *testing.T, w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("recursive") != "true" || q.Get("pagination") != "keyset" || q.Get("ref") != "abc" {
		t.Errorf("tree query = %v, want recursive keyset at ref abc", q)
	}
	all := p.entries()
	start, _ := strconv.Atoi(q.Get("page_token"))
	end := min(start+p.pageSize, len(all))
	if end < len(all) {
		next := fmt.Sprintf("http://%s%s?pagination=keyset&per_page=100&recursive=true&ref=abc&page_token=%d", r.Host, r.URL.Path, end)
		w.Header().Set("Link", fmt.Sprintf("<%s>; rel=\"next\"", next))
	}
	_ = json.NewEncoder(w).Encode(all[start:end])
}

func (p *remoteProject) blobs(t *testing.T, w http.ResponseWriter, r *http.Request) {
	var req struct {
		Query     string `json:"query"`
		Variables struct {
			FullPath string   `json:"fullPath"`
			Ref      string   `json:"ref"`
			Paths    []string `json:"paths"`
		} `json:"variables"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		t.Fatal(err)
	}
	if p.blobsDown {
		_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]any{{"message": "Field 'blobs' doesn't exist"}}})
		return
	}
	if req.Variables.FullPath != "g/p" || req.Variables.Ref != "abc" {
		t.Errorf("blobs query for %s at %s, want g/p at abc", req.Variables.FullPath, req.Variables.Ref)
	}
	withText := strings.Contains(req.Query, "rawTextBlob")
	var nodes []map[string]any
	for _, path := range req.Variables.Paths {
		c, ok := p.files[path]
		if !ok {
			continue
		}
		n := map[string]any{"path": path, "rawSize": strconv.Itoa(len(c))}
		if withText {
			p.textAsked = append(p.textAsked, path)
			n["rawTextBlob"] = c
			if strings.HasPrefix(c, "\x00") {
				n["rawTextBlob"] = nil
			}
		}
		nodes = append(nodes, n)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"project": map[string]any{
		"repository": map[string]any{"blobs": map[string]any{"nodes": nodes}},
	}}})
}

func newRemote(t *testing.T, p *remoteProject) *RemoteFiles {
	t.Helper()
	srv := p.server(t)
	t.Cleanup(srv.Close)
	r, err := NewRemoteFiles("g/p", "abc", "glpat-test", srv.URL, &configuration.Configuration{HTTPClientTimeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRemoteFilesList(t *testing.T) {
	p := &remoteProject{pageSize: 2, files: map[string]string{
		"mise.toml":                "a",
		"svc/mise.toml":            "b",
		"svc/mise-tasks/build":     "c",
		"link":                     "svc",
		"node_modules/x/mise.toml": "d",
		"sub":                      "",
	}, modes: map[string]string{"svc/mise-tasks/build": "100755", "link": "120000", "sub": "160000"}}
	r := newRemote(t, p)
	entries, err := r.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Path+" "+e.Mode.String())
	}
	want := []string{
		"link Lrwxrwxrwx", "mise.toml -rw-r--r--", "node_modules drwxr-xr-x", "node_modules/x drwxr-xr-x",
		"node_modules/x/mise.toml -rw-r--r--", "svc drwxr-xr-x", "svc/mise-tasks drwxr-xr-x",
		"svc/mise-tasks/build -rwxr-xr-x", "svc/mise.toml -rw-r--r--",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("entries =\n%v\nwant\n%v", got, want)
	}
	// 10 entries (sub included), 2 a page.
	if p.treeCalls != 5 {
		t.Errorf("%d tree requests, want 5", p.treeCalls)
	}
}

func TestRemoteFilesRead(t *testing.T) {
	cases := []struct {
		name      string
		blobsDown bool
		wantGQL   int
		wantMeta  int
		wantRaw   int
	}{
		// 54 files: two chunks, each a sizes query then a text query.
		{name: "sizes then text, one query each per 50 files", wantGQL: 4},
		// Each chunk's sizes query fails; every file is sized over REST,
		// and only those that exist under the cap are downloaded (52:
		// not gone.toml, not huge.toml).
		{name: "REST, size first, when the blobs query fails", blobsDown: true, wantGQL: 2, wantMeta: 54, wantRaw: 52},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{
				"mise.toml": "[tools]\n",
				"bin.toml":  "\x00\x01",
				"huge.toml": strings.Repeat("a", maxBlobBytes+1),
			}
			paths := []string{"mise.toml", "bin.toml", "huge.toml", "gone.toml"}
			for i := range blobsPerQuery {
				name := "many/f" + strconv.Itoa(i)
				files[name] = name
				paths = append(paths, name)
			}
			p := &remoteProject{files: files, blobsDown: tc.blobsDown}
			r := newRemote(t, p)
			got, err := r.Read(context.Background(), paths)
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			if p.gqlCalls != tc.wantGQL || p.metaCalls != tc.wantMeta || p.rawCalls != tc.wantRaw {
				t.Errorf("%d GraphQL, %d metadata and %d raw requests, want %d, %d and %d",
					p.gqlCalls, p.metaCalls, p.rawCalls, tc.wantGQL, tc.wantMeta, tc.wantRaw)
			}
			for _, asked := range p.textAsked {
				if asked == "huge.toml" {
					t.Errorf("the text of huge.toml was asked, want only its size")
				}
			}
			if b := got["mise.toml"]; string(b.Data) != "[tools]\n" || b.Err != nil {
				t.Errorf("mise.toml = %+v", b)
			}
			if b := got["huge.toml"]; b.Size != maxBlobBytes+1 || b.Data != nil {
				t.Errorf("huge.toml = size %d, %d bytes; want its size and no content", b.Size, len(b.Data))
			}
			if _, ok := got["gone.toml"]; ok {
				t.Errorf("gone.toml returned, want it left out")
			}
			if b := got["many/f49"]; string(b.Data) != "many/f49" {
				t.Errorf("many/f49 = %q", b.Data)
			}
			// GraphQL gives no text for a binary file; REST gives its bytes,
			// which the scan then fails to parse. Either way it is unreadable.
			if b := got["bin.toml"]; (b.Err == nil) != tc.blobsDown {
				t.Errorf("bin.toml = %+v; want an error over GraphQL only", b)
			}
		})
	}
}

// TestRemoteFilesFS: a listing and reads serve repofs end to end.
func TestRemoteFilesFS(t *testing.T) {
	p := &remoteProject{pageSize: 100, files: map[string]string{"svc/mise.toml": "x", "link": "svc"}, modes: map[string]string{"link": "120000"}}
	r := newRemote(t, p)
	entries, err := r.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	f := repofs.New(entries)
	if err := f.Fetch(context.Background(), r, f.Paths(func(string, fs.FileMode) bool { return true })); err != nil {
		t.Fatal(err)
	}
	if got, err := fs.ReadFile(f, "link/mise.toml"); err != nil || string(got) != "x" {
		t.Errorf("ReadFile through the link = %q, %v; want x", got, err)
	}
}

// TestRemoteFilesListErrors: an empty repository lists nothing, any other
// failure stops the read.
func TestRemoteFilesListErrors(t *testing.T) {
	cases := []struct {
		name    string
		p       *remoteProject
		wantErr string
	}{
		{name: "an empty repository has no entry", p: &remoteProject{pageSize: 100, empty: true}},
		{name: "a server error stops the read", p: &remoteProject{pageSize: 100, treeDown: true}, wantErr: "list the repository tree of g/p at abc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries, err := newRemote(t, tc.p).List(context.Background())
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("List error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || entries != nil {
				t.Errorf("List = %v, %v; want no entry and no error", entries, err)
			}
		})
	}
}

// TestRemoteFilesReadRESTErrors: over REST, a server error is the file's
// error, a binary file is returned as is (the scan then fails to parse it).
func TestRemoteFilesReadRESTErrors(t *testing.T) {
	p := &remoteProject{files: map[string]string{"mise.toml": "x"}, blobsDown: true, rawDown: true}
	got, err := newRemote(t, p).Read(context.Background(), []string{"mise.toml"})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if b, ok := got["mise.toml"]; !ok || b.Err == nil {
		t.Errorf("mise.toml = %+v, %v; want its error", b, ok)
	}
}
