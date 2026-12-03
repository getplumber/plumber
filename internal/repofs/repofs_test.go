package repofs

import (
	"context"
	"errors"
	"io/fs"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

// mapSource is a remote repository held in memory: files maps a path to
// its content; a mode of fs.ModeSymlink makes it a link to that content.
type mapSource struct {
	files    map[string]string
	modes    map[string]fs.FileMode
	reads    [][]string
	withhold map[string]bool // paths Read leaves out
}

func (m *mapSource) List(context.Context) ([]Entry, error) {
	var entries []Entry
	for p := range m.files {
		mode := m.modes[p]
		if mode == 0 {
			mode = 0o644
		}
		entries = append(entries, Entry{Path: p, Mode: mode})
	}
	return entries, nil
}

func (m *mapSource) Read(_ context.Context, paths []string) (map[string]Blob, error) {
	m.reads = append(m.reads, paths)
	out := map[string]Blob{}
	for _, p := range paths {
		if m.withhold[p] {
			continue
		}
		if c, ok := m.files[p]; ok {
			out[p] = Blob{Data: []byte(c)}
		}
	}
	return out, nil
}

func load(t *testing.T, src *mapSource, prefetch ...string) *FS {
	t.Helper()
	entries, err := src.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	f := New(entries)
	if err := f.Fetch(context.Background(), src, prefetch); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestGitMode(t *testing.T) {
	cases := []struct {
		mode   uint32
		want   fs.FileMode
		wantOK bool
	}{
		{0o100644, 0o644, true},
		{0o100755, 0o755, true},
		{0o120000, fs.ModeSymlink | 0o777, true},
		{0o40000, fs.ModeDir | 0o755, true},
		{0o160000, 0, false},
	}
	for _, tc := range cases {
		got, ok := GitMode(tc.mode)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("GitMode(%o) = %v, %v; want %v, %v", tc.mode, got, ok, tc.want, tc.wantOK)
		}
	}
}

// TestFS checks the FS against testing/fstest once every file is fetched.
func TestFS(t *testing.T) {
	src := &mapSource{files: map[string]string{
		"mise.toml":           "[tools]\n",
		"svc/mise.toml":       "x",
		"svc/tasks/build.sh":  "#!/bin/sh\n",
		"link":                "svc",
		"svc/deep/a/b/c.toml": "c",
	}, modes: map[string]fs.FileMode{"svc/tasks/build.sh": 0o755, "link": fs.ModeSymlink | 0o777}}
	f := load(t, src, "mise.toml", "svc/mise.toml", "svc/tasks/build.sh", "link", "svc/deep/a/b/c.toml")
	if err := fstest.TestFS(f, "mise.toml", "svc/mise.toml", "svc/tasks/build.sh", "svc/deep/a/b/c.toml"); err != nil {
		t.Fatal(err)
	}
	info, err := f.Stat("link/tasks/build.sh")
	if err != nil || info.Mode().Perm()&0o111 == 0 {
		t.Errorf("Stat through a link = %v, %v; want an executable file", info, err)
	}
}

func TestResolve(t *testing.T) {
	src := &mapSource{
		files: map[string]string{
			"real/mise.toml": "x",
			"in":             "real",
			"up":             "../real",
			"abs":            "/etc",
			"climb":          "../..",
			"broken":         "nowhere",
			"loop":           "loop",
			"dirlink":        "real/",
		},
		modes: map[string]fs.FileMode{},
	}
	for _, l := range []string{"in", "up", "abs", "climb", "broken", "loop", "dirlink"} {
		src.modes[l] = fs.ModeSymlink | 0o777
	}
	cases := []struct {
		name    string
		want    string
		wantErr string // substring; "not-exist" means fs.ErrNotExist
	}{
		{name: "real/mise.toml", want: "real/mise.toml"},
		{name: "in/mise.toml", want: "real/mise.toml"},
		{name: "dirlink/mise.toml", want: "real/mise.toml"},
		{name: "real/../real/mise.toml", wantErr: "invalid"},
		{name: "missing.toml", wantErr: "not-exist"},
		{name: "in/missing.toml", wantErr: "not-exist"},
		{name: "up", wantErr: "outside the repository"},
		{name: "abs", wantErr: "outside the repository"},
		{name: "climb", wantErr: "outside the repository"},
		{name: "broken", wantErr: "broken symlink"},
		{name: "loop", wantErr: "too many levels"},
	}
	f := load(t, src, "real/mise.toml", "in", "up", "abs", "climb", "broken", "loop", "dirlink")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := f.Resolve(tc.name)
			switch {
			case tc.wantErr == "not-exist":
				if !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("Resolve = %q, %v; want not-exist", got, err)
				}
			case tc.wantErr != "":
				if err == nil || errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("Resolve = %q, %v; want an error with %q that is not not-exist", got, err, tc.wantErr)
				}
			case err != nil || got != tc.want:
				t.Errorf("Resolve = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestRounds(t *testing.T) {
	cases := []struct {
		name      string
		src       *mapSource
		prefetch  []string
		read      []string // files the reader opens, each round
		maxRounds int
		want      string
		wantErr   string
		wantReads [][]string
	}{
		{
			name:      "everything prefetched: no round",
			src:       &mapSource{files: map[string]string{"a": "A", "b": "B"}},
			prefetch:  []string{"a", "b"},
			read:      []string{"a", "b"},
			maxRounds: 3,
			want:      "AB",
			wantReads: [][]string{{"a", "b"}},
		},
		{
			name:      "the files a run reaches are fetched in one batch",
			src:       &mapSource{files: map[string]string{"a": "A", "x/b": "B", "x/c": "C"}},
			prefetch:  []string{"a"},
			read:      []string{"a", "x/b", "x/c"},
			maxRounds: 3,
			want:      "ABC",
			wantReads: [][]string{{"a"}, {"x/b", "x/c"}},
		},
		{
			name:      "a file the remote leaves out is unreadable, not fetched again",
			src:       &mapSource{files: map[string]string{"a": "A"}, withhold: map[string]bool{"a": true}},
			read:      []string{"a"},
			maxRounds: 3,
			wantErr:   "did not return it",
			wantReads: [][]string{{"a"}},
		},
		{
			name:      "past maxRounds the run stops",
			src:       &mapSource{files: map[string]string{"a": "A"}},
			read:      []string{"a"},
			maxRounds: 0,
			wantErr:   "after 0 rounds: a",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := load(t, tc.src, tc.prefetch...)
			got, err := Rounds(context.Background(), f, tc.src, tc.maxRounds, func(f *FS) (string, error) {
				// Like the mise scan, a failed read does not stop the run.
				var b strings.Builder
				var first error
				for _, p := range tc.read {
					data, err := fs.ReadFile(f, p)
					if err != nil && first == nil {
						first = err
					}
					b.Write(data)
				}
				return b.String(), first
			})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("Rounds error = %v, want %q", err, tc.wantErr)
				}
			} else if err != nil || got != tc.want {
				t.Errorf("Rounds = %q, %v; want %q", got, err, tc.want)
			}
			if !reflect.DeepEqual(nonEmpty(tc.src.reads), tc.wantReads) {
				t.Errorf("reads = %v, want %v", tc.src.reads, tc.wantReads)
			}
		})
	}
}

func nonEmpty(in [][]string) [][]string {
	var out [][]string
	for _, r := range in {
		if len(r) > 0 {
			out = append(out, r)
		}
	}
	return out
}

func TestOpenUnfetched(t *testing.T) {
	src := &mapSource{files: map[string]string{"a": "A"}}
	f := load(t, src)
	if _, err := f.Open("a"); !errors.Is(err, ErrNotFetched) {
		t.Errorf("Open of an unfetched file = %v, want ErrNotFetched", err)
	}
	if blobs := f.takeMisses(); !reflect.DeepEqual(blobs, []string{"a"}) {
		t.Errorf("misses = %v, want [a]", blobs)
	}
}

func TestBlobError(t *testing.T) {
	f := New([]Entry{{Path: "big.toml", Mode: 0o644}})
	f.blobs["big.toml"] = Blob{Size: 3 << 20, Err: errors.New("binary")}
	info, err := f.Stat("big.toml")
	if err != nil || info.Size() != 3<<20 {
		t.Errorf("Stat = %v, %v; want the remote size", info, err)
	}
	if _, err := f.Open("big.toml"); err == nil || !strings.Contains(err.Error(), "binary") {
		t.Errorf("Open = %v, want the blob error", err)
	}
}

func TestLinks(t *testing.T) {
	long := strings.Repeat("L/", maxLinkTarget/2+1)
	cases := []struct {
		name    string
		blob    Blob
		fetched bool // the link's target was fetched
		want    string
		wantErr string // substring; ErrNotFetched is "not fetched"
	}{
		{name: "a fetched link resolves", blob: Blob{Data: []byte("real")}, fetched: true, want: "real/mise.toml"},
		{name: "a link not fetched yet is a miss", wantErr: "not fetched"},
		{name: "a target over PATH_MAX is refused", blob: Blob{Data: []byte(long)}, fetched: true, wantErr: "target too long"},
		{name: "a target the remote gave no text for is refused", blob: Blob{Size: 3 << 20}, fetched: true, wantErr: "target too long"},
		{name: "an empty target is refused", blob: Blob{}, fetched: true, wantErr: "empty symbolic link target"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := New([]Entry{{Path: "real/mise.toml", Mode: 0o644}, {Path: "L", Mode: fs.ModeSymlink | 0o777}})
			if tc.fetched {
				f.blobs["L"] = tc.blob
			}
			got, err := f.Resolve("L/mise.toml")
			switch {
			case tc.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("Resolve = %q, %v; want %q", got, err, tc.wantErr)
				}
			case err != nil || got != tc.want:
				t.Errorf("Resolve = %q, %v; want %q", got, err, tc.want)
			}
			if !tc.fetched {
				if m := f.takeMisses(); !reflect.DeepEqual(m, []string{"L"}) {
					t.Errorf("misses = %v, want [L]", m)
				}
			}
		})
	}
}

func TestReadLink(t *testing.T) {
	f := New([]Entry{{Path: "a", Mode: 0o644}, {Path: "l", Mode: fs.ModeSymlink | 0o777}})
	f.blobs["l"] = Blob{Data: []byte("a")}
	if got, err := f.ReadLink("l"); err != nil || got != "a" {
		t.Errorf("ReadLink(l) = %q, %v; want a", got, err)
	}
	if _, err := f.ReadLink("a"); err == nil {
		t.Errorf("ReadLink of a file = nil error, want one")
	}
}

func TestFetchLimits(t *testing.T) {
	t.Run("past MaxFetch files the repository is too large", func(t *testing.T) {
		files := map[string]string{}
		var paths []string
		for i := range MaxFetch + 1 {
			p := "f" + strconv.Itoa(i)
			files[p] = "x"
			paths = append(paths, p)
		}
		src := &mapSource{files: files}
		f := load(t, src)
		if err := f.Fetch(context.Background(), src, paths); !errors.Is(err, ErrTooLarge) {
			t.Errorf("Fetch error = %v, want ErrTooLarge", err)
		}
		if len(src.reads) != 0 {
			t.Errorf("%d reads, want none past the cap", len(src.reads))
		}
	})
	t.Run("Paths leaves out the files already fetched", func(t *testing.T) {
		src := &mapSource{files: map[string]string{"a": "A", "b": "B"}}
		f := load(t, src, "a")
		if got := f.Paths(func(string, fs.FileMode) bool { return true }); !reflect.DeepEqual(got, []string{"b"}) {
			t.Errorf("Paths = %v, want [b]", got)
		}
	})
	t.Run("a failed read fails the round", func(t *testing.T) {
		f := load(t, &mapSource{files: map[string]string{"a": "A"}})
		_, err := Rounds(context.Background(), f, failingSource{}, MaxRounds, func(f *FS) (string, error) {
			_, err := fs.ReadFile(f, "a")
			return "", err
		})
		if err == nil || !strings.Contains(err.Error(), "remote down") {
			t.Errorf("Rounds error = %v, want the read error", err)
		}
	})
}

type failingSource struct{}

func (failingSource) List(context.Context) ([]Entry, error) { return nil, errors.New("remote down") }
func (failingSource) Read(context.Context, []string) (map[string]Blob, error) {
	return nil, errors.New("remote down")
}
