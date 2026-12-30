package github

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync/atomic"

	ghapi "github.com/cli/go-gh/v2/pkg/api"
	"golang.org/x/sync/errgroup"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/remotecode"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/image"
	providergithub "github.com/getplumber/plumber/v1/internal/provider/github"
	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

const (
	maxSourceBytes  = 16 << 20
	parallelSources = 16
)

var gitHubOwners = []string{"actions", "github"}

type sourceFile struct {
	fetch   fetch
	source  *document.Source
	address string
}

type fetch struct {
	owner, repo, commit, path string
}

type fetched struct {
	commands []remotecode.Command
	complete bool
	err      error
}

func scansSource(ref model.Reference) bool {
	return !model.IsWorkflowFile(ref.Path) && !slices.Contains(gitHubOwners, strings.ToLower(ref.Owner))
}

func (r *importReader) source(imp imported, host string, d definition) {
	if !imp.asks.sources || errors.Is(d.err, fs.ErrNotExist) {
		return
	}
	src := &document.Source{Commands: []remotecode.Command{}, Unread: []string{}}
	r.doc.ImportData.Sources[imp.ref.Key()] = src
	if d.err != nil {
		src.Unread = append(src.Unread, model.ActionFiles[0])
		return
	}
	declared, guessed := path.Join(imp.ref.Path, model.Dockerfile), []string(nil)
	if d.path != "" {
		var err error
		address := blobURL(host, imp.ref, d.path)
		declared, guessed, err = scanDefinition(src, imp.ref.Path, address, d.text)
		if errors.Is(err, yamldoc.ErrTooManyCopies) {
			src.Unread = append(src.Unread, address)
			return
		}
	}
	files := slices.DeleteFunc(guessed, func(file string) bool { return file == declared || !slices.Contains(d.entryPoints, file) })
	if declared != "" {
		files = append([]string{declared}, files...)
	}
	for _, file := range files {
		at := fetch{owner: strings.ToLower(imp.ref.Owner), repo: strings.ToLower(imp.ref.Repo), commit: d.commit, path: file}
		r.sources = append(r.sources, sourceFile{fetch: at, source: src, address: blobURL(host, imp.ref, file)})
	}
}

func scanDefinition(src *document.Source, dir, address, text string) (declared string, guessed []string, err error) {
	add(src, address, scan(text))
	a, err := model.ParseAction(address, []byte(text))
	if err != nil {
		return "", nil, err
	}
	if !strings.EqualFold(strings.TrimSpace(a.Runs.Using), "docker") {
		for _, file := range model.EntryPoints {
			guessed = append(guessed, path.Join(dir, file))
		}
		return inRepository(dir, a.Runs.Main), guessed, nil
	}
	if name, ok := strings.CutPrefix(a.Runs.Image, model.DockerPrefix); ok {
		parsed := image.ParseReference(name)
		src.Image = &document.SourceImage{Uses: a.Runs.Image, Tag: parsed.Tag, Digest: parsed.Digest, File: address, Line: a.Runs.Plumber.ImageLine}
		return "", nil, nil
	}
	if strings.EqualFold(a.Runs.Image, model.Dockerfile) {
		return path.Join(dir, model.Dockerfile), nil, nil
	}
	return inRepository(dir, cmp.Or(a.Runs.Image, model.Dockerfile)), nil, nil
}

func inRepository(dir, file string) string {
	if p := path.Join(dir, file); file != "" && fs.ValidPath(p) {
		return p
	}
	return ""
}

func scan(text string) fetched {
	commands, complete := remotecode.Commands(text)
	return fetched{commands: commands, complete: complete}
}

func add(src *document.Source, address string, got fetched) {
	for _, command := range got.commands {
		command.File = address
		src.Commands = append(src.Commands, command)
	}
	if !got.complete {
		src.Unread = append(src.Unread, address)
	}
}

func (r *importReader) ownSource() {
	if !r.wanted.sources {
		return
	}
	name, data, err := readAction(r.in.Files, "")
	if name == "" {
		return
	}
	src := &document.Source{Commands: []remotecode.Command{}, Unread: []string{}}
	r.doc.ImportData.OwnSource = src
	if err != nil {
		r.unread(src, name, err)
		return
	}
	declared, guessed, err := scanDefinition(src, "", name, string(data))
	if errors.Is(err, yamldoc.ErrTooManyCopies) {
		r.unread(src, name, err)
		return
	}
	if declared != "" && !r.ownFile(src, declared) && !r.in.Offline() {
		r.sources = append(r.sources, sourceFile{fetch: fetch{path: declared}, source: src, address: declared})
	}
	for _, file := range guessed {
		if file != declared {
			r.ownFile(src, file)
		}
	}
}

func (r *importReader) ownFile(src *document.Source, name string) (found bool) {
	file, err := r.in.Files.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	var text string
	if err == nil {
		text, err = readLimited(file)
		err = errors.Join(err, file.Close())
	}
	if err != nil {
		r.unread(src, name, err)
		return true
	}
	add(src, name, scan(text))
	return true
}

func (r *importReader) unread(src *document.Source, file string, err error) {
	src.Unread = append(src.Unread, file)
	r.in.Degraded.NotRead(file, reason(err))
}

func (r *importReader) readSources(ctx context.Context, s *providergithub.Session) {
	results := map[fetch]*fetched{}
	for i := range r.sources {
		file := &r.sources[i]
		if file.fetch.owner == "" {
			file.fetch.owner, file.fetch.repo, file.fetch.commit = s.Owner, s.Repo, s.SHA
		}
		results[file.fetch] = &fetched{}
	}
	var g errgroup.Group
	g.SetLimit(parallelSources)
	var lost atomic.Int64
	var last atomic.Pointer[error]
	for at, result := range results {
		g.Go(func() error {
			if lost.Load() >= maxLostAlone {
				result.err = *last.Load()
				return nil
			}
			text, err := readFile(ctx, s, at)
			if unfinished(err) {
				last.Store(&err)
				lost.Add(1)
			}
			*result = scan(text)
			result.err = err
			return nil
		})
	}
	_ = g.Wait() //nolint:errcheck // each file keeps its own error
	for _, file := range r.sources {
		switch got := results[file.fetch]; {
		case got.err == nil:
			add(file.source, file.address, *got)
		case !errors.Is(got.err, fs.ErrNotExist):
			r.unread(file.source, file.address, got.err)
		}
	}
}

func readFile(ctx context.Context, s *providergithub.Session, at fetch) (text string, err error) {
	segments := strings.Split(at.path, "/")
	for i, segment := range segments {
		segments[i] = url.PathEscape(segment)
	}
	address := fmt.Sprintf("repos/%s/%s/contents/%s?ref=%s", at.owner, at.repo, strings.Join(segments, "/"), url.QueryEscape(at.commit))
	res, err := s.Raw.RequestWithContext(ctx, http.MethodGet, address, nil)
	if failure, ok := errors.AsType[*ghapi.HTTPError](err); ok && failure.StatusCode == http.StatusNotFound {
		return "", fs.ErrNotExist
	}
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, res.Body.Close()) }()
	return readLimited(res.Body)
}

func readLimited(r io.Reader) (string, error) {
	var out strings.Builder
	n, err := io.Copy(&out, io.LimitReader(r, maxSourceBytes+1))
	if err == nil && n > maxSourceBytes {
		return "", fmt.Errorf("it is over %d MiB", maxSourceBytes>>20)
	}
	return out.String(), err
}

func blobURL(host string, ref model.Reference, file string) string {
	address := url.URL{Scheme: "https", Host: host, Path: path.Join("/", ref.Owner, ref.Repo, "blob", ref.Ref, file)}
	return address.String()
}
