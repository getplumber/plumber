// Package repofs serves a remote repository as a read-only file system
// built from its tree listing, so code written for a checkout (the mise
// scan) reads a repository that is not checked out.
//
// The listing is read first, then file contents on demand in batches: a
// read of a file whose content was not fetched fails with ErrNotFetched
// and is recorded. Rounds fetches every recorded path in one call and
// runs the reader again, so a scan costs one listing and one content
// fetch per round, never one request per file.
package repofs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"
	"time"
)

// ErrNotFetched is the error of a read the listing or the fetched
// contents cannot answer yet. Rounds fetches what it names.
var ErrNotFetched = errors.New("not fetched from the remote repository")

// ErrTooLarge is the error of a repository too large to read remotely:
// a listing the remote truncated, or more files to fetch than MaxFetch.
// The caller reports what reads it as not evaluated, not the run as
// failed.
var ErrTooLarge = errors.New("repository too large to read remotely")

const (
	// MaxRounds bounds the fetch rounds of Rounds: the first fetch reads
	// every file a reader wants by name, a later round only what it
	// reaches (a task include, a symlink target).
	MaxRounds = 4
	// MaxFetch bounds the files one FS fetches over all rounds. The
	// repository is not trusted: past it, a crafted repository (many
	// symlinks, huge task directories) would spend the user's API quota.
	MaxFetch = 5000
	// maxLinks bounds the symlinks one path resolution follows, as the OS
	// does (ELOOP).
	maxLinks = 255
	// maxLinkTarget bounds a symlink target, as the OS does (PATH_MAX). A
	// longer one is refused: each follow requeues the whole target.
	maxLinkTarget = 4096
)

// Entry is one file of the tree listing: a path relative to the
// repository root (slash separated) and its mode (a regular file with
// its permission bits, fs.ModeSymlink, or fs.ModeDir).
type Entry struct {
	Path string
	Mode fs.FileMode
}

// GitMode converts a git tree entry mode (100644, 100755, 120000, 40000)
// to an fs.FileMode. A submodule (160000) or an unknown mode is not a
// file of the repository: ok is false.
func GitMode(mode uint32) (m fs.FileMode, ok bool) {
	switch mode {
	case 0o100644, 0o100664:
		return 0o644, true
	case 0o100755:
		return 0o755, true
	case 0o120000:
		return fs.ModeSymlink | 0o777, true
	case 0o40000:
		return fs.ModeDir | 0o755, true
	}
	return 0, false
}

// Blob is the fetched content of one file. Err is set when the remote
// could not give it (binary, truncated, too large); Size is the file
// size the remote reports, which may exceed len(Data).
type Blob struct {
	Data []byte
	Size int64
	Err  error
}

// Source reads a remote repository.
type Source interface {
	// List returns every entry of the repository.
	List(ctx context.Context) ([]Entry, error)
	// Read returns the content of each path. A path left out of the
	// result counts as unreadable.
	Read(ctx context.Context, paths []string) (map[string]Blob, error)
}

type node struct {
	mode     fs.FileMode
	children map[string]bool // directories only
}

// FS is the repository tree. It implements fs.FS, fs.StatFS,
// fs.ReadDirFS and fs.ReadLinkFS, plus Resolve (mise.FS). It is not safe
// for concurrent use.
type FS struct {
	nodes   map[string]*node
	blobs   map[string]Blob
	misses  map[string]bool
	fetched int
}

// New returns the FS of a tree listing.
func New(entries []Entry) *FS {
	f := &FS{
		nodes:  map[string]*node{".": {mode: fs.ModeDir | 0o755, children: map[string]bool{}}},
		blobs:  map[string]Blob{},
		misses: map[string]bool{},
	}
	for _, e := range entries {
		f.put(e.Path, e.Mode)
	}
	return f
}

// put adds p and the directories above it.
func (f *FS) put(p string, mode fs.FileMode) {
	p = clean(p)
	if p == "." {
		return
	}
	if _, ok := f.nodes[p]; ok {
		return
	}
	n := &node{mode: mode}
	if mode.IsDir() {
		n.children = map[string]bool{}
	}
	f.nodes[p] = n
	parent := path.Dir(p)
	f.put(parent, fs.ModeDir|0o755)
	f.nodes[parent].children[path.Base(p)] = true
}

func clean(p string) string {
	p = strings.Trim(p, "/")
	if p == "" {
		return "."
	}
	return path.Clean(p)
}

// Paths returns the files of the listing (not directories) that keep
// returns true for, in path order.
func (f *FS) Paths(keep func(p string, mode fs.FileMode) bool) []string {
	var out []string
	for p, n := range f.nodes {
		if n.mode.IsDir() {
			continue
		}
		if _, fetched := f.blobs[p]; fetched {
			continue
		}
		if keep(p, n.mode) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// Fetch reads the content of paths through src. A path src leaves out is
// unreadable rather than fetched again.
func (f *FS) Fetch(ctx context.Context, src Source, paths []string) error {
	var todo []string
	for _, p := range paths {
		if _, done := f.blobs[p]; !done {
			todo = append(todo, p)
		}
	}
	if len(todo) == 0 {
		return nil
	}
	if f.fetched+len(todo) > MaxFetch {
		return fmt.Errorf("%w: more than %d files to read", ErrTooLarge, MaxFetch)
	}
	f.fetched += len(todo)
	got, err := src.Read(ctx, todo)
	if err != nil {
		return err
	}
	for _, p := range todo {
		b, ok := got[p]
		if !ok {
			b = Blob{Err: errors.New("the remote repository did not return it")}
		}
		f.blobs[p] = b
	}
	return nil
}

// Rounds runs read, then fetches every file read reached but the FS had
// no content for, and runs read again, until a run reaches nothing new.
// It stops with an error after maxRounds fetches.
func Rounds[T any](ctx context.Context, f *FS, src Source, maxRounds int, read func(*FS) (T, error)) (T, error) {
	for round := 0; ; round++ {
		v, err := read(f)
		missed := f.takeMisses()
		if len(missed) == 0 {
			return v, err
		}
		if round == maxRounds {
			var zero T
			return zero, fmt.Errorf("remote repository: still reaching unfetched files after %d rounds: %s", maxRounds, strings.Join(missed, ", "))
		}
		if err := f.Fetch(ctx, src, missed); err != nil {
			var zero T
			return zero, err
		}
	}
}

func (f *FS) takeMisses() []string {
	out := make([]string, 0, len(f.misses))
	for p := range f.misses {
		out = append(out, p)
	}
	sort.Strings(out)
	f.misses = map[string]bool{}
	return out
}

// lookup returns the node at the exact tree path p (no symlink followed).
func (f *FS) lookup(p string) (*node, error) {
	if n, ok := f.nodes[p]; ok {
		return n, nil
	}
	return nil, fs.ErrNotExist
}

// content returns the fetched content of the file at tree path p.
func (f *FS) content(p string) (Blob, error) {
	b, ok := f.blobs[p]
	if !ok {
		f.misses[p] = true
		return Blob{}, ErrNotFetched
	}
	return b, b.Err
}

var errOutside = errors.New("resolves outside the repository")

// walk resolves name to a tree path, following every symlink on the way,
// and the last one too when followLast is set. A link's target is read
// relative to the link's directory; an absolute target or one climbing
// above the root leaves the repository.
func (f *FS) walk(name string, followLast bool) (string, error) {
	queue := strings.Split(name, "/")
	resolved := "."
	links := 0
	for len(queue) > 0 {
		c := queue[0]
		queue = queue[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			if resolved == "." {
				return "", errOutside
			}
			resolved = path.Dir(resolved)
			continue
		}
		next := path.Join(resolved, c)
		n, err := f.lookup(next)
		if err != nil {
			return "", err
		}
		if n.mode&fs.ModeSymlink != 0 && (len(queue) > 0 || followLast) {
			links++
			if links > maxLinks {
				return "", errors.New("too many levels of symbolic links")
			}
			b, err := f.content(next)
			if err != nil {
				return "", err
			}
			// A target over the cap, or one the remote gave no text for (a
			// link over 2 MiB), cannot be resolved: refuse it rather than
			// read it as "" (the link's own directory).
			if b.Size > maxLinkTarget || len(b.Data) > maxLinkTarget {
				return "", errors.New("symbolic link target too long")
			}
			target := string(b.Data)
			if target == "" {
				return "", errors.New("empty symbolic link target")
			}
			if path.IsAbs(target) {
				return "", errOutside
			}
			queue = append(strings.Split(target, "/"), queue...)
			continue
		}
		if len(queue) > 0 && !n.mode.IsDir() {
			return "", fs.ErrNotExist
		}
		resolved = next
	}
	return resolved, nil
}

func pathErr(op, name string, err error) error {
	return &fs.PathError{Op: op, Path: name, Err: err}
}

// Lstat describes name without following a final symlink.
func (f *FS) Lstat(name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, pathErr("lstat", name, fs.ErrInvalid)
	}
	if name == "." {
		return f.info(".", f.nodes["."]), nil
	}
	parent, err := f.walk(path.Dir(name), true)
	if err != nil {
		return nil, pathErr("lstat", name, err)
	}
	p := path.Join(parent, path.Base(name))
	n, err := f.lookup(p)
	if err != nil {
		return nil, pathErr("lstat", name, err)
	}
	return f.info(p, n), nil
}

// Resolve returns name with every symlink resolved, with the semantics
// of mise.FS.Resolve.
func (f *FS) Resolve(name string) (string, error) {
	if _, err := f.Lstat(name); err != nil {
		return "", err
	}
	p, err := f.walk(name, true)
	switch {
	case err == nil:
		return p, nil
	case errors.Is(err, ErrNotFetched):
		return "", pathErr("resolve", name, err)
	case errors.Is(err, errOutside):
		return "", errOutside
	case errors.Is(err, fs.ErrNotExist):
		// Not %w: the link exists, so its not-exist must not read as a
		// missing file.
		return "", errors.New("broken symlink: no such file or directory")
	}
	return "", err
}

// ReadLink returns the target of the symlink name.
func (f *FS) ReadLink(name string) (string, error) {
	info, err := f.Lstat(name)
	if err != nil {
		return "", err
	}
	if info.Mode()&fs.ModeSymlink == 0 {
		return "", pathErr("readlink", name, fs.ErrInvalid)
	}
	parent, _ := f.walk(path.Dir(name), true)
	b, err := f.content(path.Join(parent, path.Base(name)))
	if err != nil {
		return "", pathErr("readlink", name, err)
	}
	return string(b.Data), nil
}

// Stat describes name, following symlinks.
func (f *FS) Stat(name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, pathErr("stat", name, fs.ErrInvalid)
	}
	p, err := f.walk(name, true)
	if err != nil {
		return nil, pathErr("stat", name, err)
	}
	return f.info(p, f.nodes[p]), nil
}

// ReadDir lists the directory name, following symlinks, in name order.
func (f *FS) ReadDir(name string) ([]fs.DirEntry, error) {
	if !fs.ValidPath(name) {
		return nil, pathErr("readdir", name, fs.ErrInvalid)
	}
	p, err := f.walk(name, true)
	if err != nil {
		return nil, pathErr("readdir", name, err)
	}
	n := f.nodes[p]
	if !n.mode.IsDir() {
		return nil, pathErr("readdir", name, errors.New("not a directory"))
	}
	names := make([]string, 0, len(n.children))
	for c := range n.children {
		names = append(names, c)
	}
	slices.Sort(names)
	out := make([]fs.DirEntry, 0, len(names))
	for _, c := range names {
		cp := path.Join(p, c)
		out = append(out, fs.FileInfoToDirEntry(f.info(cp, f.nodes[cp])))
	}
	return out, nil
}

// Open opens name, following symlinks. A file whose content was not
// fetched fails with ErrNotFetched.
func (f *FS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, pathErr("open", name, fs.ErrInvalid)
	}
	p, err := f.walk(name, true)
	if err != nil {
		return nil, pathErr("open", name, err)
	}
	n := f.nodes[p]
	if n.mode.IsDir() {
		entries, err := f.ReadDir(p)
		if err != nil {
			return nil, err
		}
		return &dirFile{info: f.info(p, n), entries: entries}, nil
	}
	b, err := f.content(p)
	if err != nil {
		return nil, pathErr("open", name, err)
	}
	return &file{info: f.info(p, n), r: bytes.NewReader(b.Data)}, nil
}

// info describes the node at tree path p. A file's size is the fetched
// size, 0 until its content is fetched.
func (f *FS) info(p string, n *node) fs.FileInfo {
	var size int64
	if b, ok := f.blobs[p]; ok {
		size = b.Size
		if size == 0 {
			size = int64(len(b.Data))
		}
	}
	return fileInfo{name: path.Base(p), mode: n.mode, size: size}
}

type fileInfo struct {
	name string
	mode fs.FileMode
	size int64
}

func (i fileInfo) Name() string       { return i.name }
func (i fileInfo) Size() int64        { return i.size }
func (i fileInfo) Mode() fs.FileMode  { return i.mode }
func (i fileInfo) ModTime() time.Time { return time.Time{} }
func (i fileInfo) IsDir() bool        { return i.mode.IsDir() }
func (i fileInfo) Sys() any           { return nil }

type file struct {
	info fs.FileInfo
	r    *bytes.Reader
}

func (f *file) Stat() (fs.FileInfo, error) { return f.info, nil }
func (f *file) Read(b []byte) (int, error) { return f.r.Read(b) }
func (f *file) Close() error               { return nil }

type dirFile struct {
	info    fs.FileInfo
	entries []fs.DirEntry
	off     int
}

func (d *dirFile) Stat() (fs.FileInfo, error) { return d.info, nil }
func (d *dirFile) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: d.info.Name(), Err: errors.New("is a directory")}
}
func (d *dirFile) Close() error { return nil }

// ReadDir implements fs.ReadDirFile.
func (d *dirFile) ReadDir(n int) ([]fs.DirEntry, error) {
	rest := d.entries[d.off:]
	if n <= 0 {
		d.off = len(d.entries)
		return rest, nil
	}
	if len(rest) == 0 {
		return nil, io.EOF
	}
	if n > len(rest) {
		n = len(rest)
	}
	d.off += n
	return rest[:n], nil
}
