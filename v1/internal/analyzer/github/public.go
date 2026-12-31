package github

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"maps"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sync/errgroup"

	ghapi "github.com/cli/go-gh/v2/pkg/api"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	providergithub "github.com/getplumber/plumber/v1/internal/provider/github"
)

const (
	peeled        = "^{}"
	maxLinks      = 5
	maxLinkTarget = 1024
	maxDefinition = 512 << 10
)

type repositoryRefs struct {
	commits map[string]string
	err     error
}

func refused(err error) bool {
	return errors.Is(err, errNoToken) || err != nil && reason(err) == missingRight
}

func (r *importReader) readPublic(ctx context.Context, s *providergithub.Session, level []imported, definitions []definition) {
	if s.Public == nil {
		return
	}
	var again []int
	unread := map[string]model.Reference{}
	for n, d := range definitions {
		if !refused(d.err) {
			continue
		}
		again = append(again, n)
		if _, asked := r.publicRefs[level[n].ref.Repository()]; !asked {
			unread[level[n].ref.Repository()] = level[n].ref
		}
	}
	r.readRefs(ctx, s, unread)
	var g errgroup.Group
	g.SetLimit(parallelSources)
	for _, n := range again {
		refs := r.publicRefs[level[n].ref.Repository()]
		if refs.err != nil {
			definitions[n].err = refs.err
		}
		if refs.commits == nil {
			continue
		}
		g.Go(func() error {
			definitions[n] = r.publicDefinition(ctx, s, level[n], refs.commits, definitions[n])
			return nil
		})
	}
	_ = g.Wait() //nolint:errcheck // each definition keeps its own error
}

func (r *importReader) readRefs(ctx context.Context, s *providergithub.Session, repositories map[string]model.Reference) {
	var g errgroup.Group
	g.SetLimit(parallelSources)
	var mu sync.Mutex
	for name, ref := range repositories {
		g.Go(func() error {
			var refs repositoryRefs
			refs.err = r.publicReads.do(func() (err error) {
				refs.commits, err = s.Public.Refs(ctx, ref.Owner, ref.Repo)
				return err
			})
			r.in.Log.Debug().Err(refs.err).Msgf("github: the public files of %s are read without a token", name)
			if errors.Is(refs.err, fs.ErrNotExist) {
				refs.err = nil
			}
			mu.Lock()
			defer mu.Unlock()
			r.publicRefs[name] = refs
			return nil
		})
	}
	_ = g.Wait() //nolint:errcheck // each repository keeps its own error
}

func commitOf(refs map[string]string, name string) string {
	return cmp.Or(refs[name+peeled], refs[name])
}

func (r *importReader) publicDefinition(ctx context.Context, s *providergithub.Session, imp imported, refs map[string]string, d definition) definition {
	answer, err := r.publicAnswer(ctx, s, imp, refs)
	public := definition{err: err}
	if err == nil {
		public = imp.definition(answer)
	}
	public.answer, public.public = answer, true
	public.vulnerabilities, public.advisoriesErr = d.vulnerabilities, d.advisoriesErr
	return public
}

func (r *importReader) publicAnswer(ctx context.Context, s *providergithub.Session, imp imported, refs map[string]string) (*repositoryAnswer, error) {
	a := &repositoryAnswer{}
	if imp.asks.repository {
		a.Repository, a.repositoryErr = publicRepository(ctx, s, imp.ref)
	}
	tag, branch := commitOf(refs, tagPrefix+imp.ref.Ref), commitOf(refs, branchPrefix+imp.ref.Ref)
	commit, known := cmp.Or(tag, branch, commitOf(refs, "refs/"+imp.ref.Ref), commitOf(refs, imp.ref.Ref)), true
	if model.IsCommitSHA(imp.ref.Ref) {
		commit, known = pinnedCommit(refs, strings.ToLower(imp.ref.Ref))
	}
	if imp.asks.revision {
		a.Revision = model.Revision{Tag: gitRef(tag), Branch: gitRef(branch)}
	}
	if commit == "" {
		return a, nil
	}
	files, err := r.publicFiles(ctx, s, imp, commit)
	if err == nil && len(files) == 0 && !known {
		pinned := commit
		commit, err = publicCommit(ctx, s, imp.ref, pinned)
		if errors.Is(err, fs.ErrNotExist) {
			return a, nil
		}
		if err == nil && commit != pinned {
			files, err = r.publicFiles(ctx, s, imp, commit)
		}
	}
	a.Commit, a.Files = &model.GitObject{OID: commit}, files
	if imp.asks.revision {
		a.Object = &model.GitObject{Typename: "Commit"}
	}
	if imp.asks.immutable && tag != "" {
		a.Release = r.publicRelease(ctx, s, imp.ref)
	}
	return a, err
}

func pinnedCommit(refs map[string]string, sha string) (commit string, known bool) {
	for name, object := range refs {
		if object == sha {
			return commitOf(refs, name), true
		}
	}
	return sha, false
}

func publicCommit(ctx context.Context, s *providergithub.Session, ref model.Reference, sha string) (string, error) {
	objects := providergithub.RepoPath(ref.Owner, ref.Repo) + "/git/"
	err := s.Public.REST(ctx, objects+"commits/"+sha, &struct{}{})
	if !errors.Is(err, fs.ErrNotExist) {
		return sha, err
	}
	var tag struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	err = s.Public.REST(ctx, objects+"tags/"+sha, &tag)
	return cmp.Or(tag.Object.SHA, sha), err
}

func gitRef(commit string) *model.GitRef {
	if commit == "" {
		return nil
	}
	return &model.GitRef{Target: &model.GitObject{OID: commit}}
}

func publicRepository(ctx context.Context, s *providergithub.Session, ref model.Reference) (model.Repository, error) {
	var answer struct {
		Archived bool `json:"archived"`
		Stars    int  `json:"stargazers_count"`
	}
	address := providergithub.RepoPath(ref.Owner, ref.Repo)
	err := s.REST.DoWithContext(ctx, http.MethodGet, address, nil, &answer)
	if refused(err) {
		err = s.Public.REST(ctx, address, &answer)
	}
	return model.Repository{IsArchived: answer.Archived, StargazerCount: answer.Stars}, err
}

func (r *importReader) publicRelease(ctx context.Context, s *providergithub.Session, ref model.Reference) *model.Release {
	var release model.Release
	err := s.Public.REST(ctx, providergithub.RepoPath(ref.Owner, ref.Repo)+"/releases/tags/"+providergithub.EscapePath(ref.Ref), &release)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		r.in.Degraded.NotRead("the release of "+ref.String(), reason(err))
		return nil
	}
	return &release
}

func (r *importReader) publicFiles(ctx context.Context, s *providergithub.Session, imp imported, commit string) (files map[string]*entry, err error) {
	err = r.publicReads.do(func() (err error) {
		files, err = publicEntries(ctx, s, imp, commit)
		return err
	})
	return files, err
}

func publicEntries(ctx context.Context, s *providergithub.Session, imp imported, commit string) (map[string]*entry, error) {
	for _, file := range imp.files() {
		text, link, err := publicText(ctx, s, fetch{owner: imp.ref.Owner, repo: imp.ref.Repo, commit: commit, path: file.path})
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		found := &entry{Object: &blob{IsTruncated: len(text) > maxDefinition}}
		if !found.Object.IsTruncated {
			text = strings.ToValidUTF8(text, string(utf8.RuneError))
			found.Object.Text, found.Object.IsBinary = &text, strings.Contains(text, "\x00")
		}
		if link {
			found.Mode = symlink
		}
		files := map[string]*entry{file.alias: found}
		if imp.asks.sources {
			for n := range model.EntryPoints {
				files[entryPointAlias(n)] = &entry{}
			}
		}
		return files, nil
	}
	return map[string]*entry{}, nil
}

func publicSource(ctx context.Context, s *providergithub.Session, at fetch) (string, error) {
	text, _, err := publicText(ctx, s, at)
	return text, err
}

func publicText(ctx context.Context, s *providergithub.Session, at fetch) (text string, link bool, err error) {
	text, err = publicFile(ctx, s, at)
	for range maxLinks {
		target := linkTarget(at.path, text)
		if err != nil || target == "" {
			break
		}
		at.path = target
		linked, linkErr := publicFile(ctx, s, at)
		if noSuchFile(linkErr) {
			break
		}
		text, link, err = linked, true, linkErr
	}
	return text, link, err
}

func noSuchFile(err error) bool {
	e, ok := errors.AsType[*ghapi.HTTPError](err)
	return errors.Is(err, fs.ErrNotExist) || ok && e.StatusCode == http.StatusBadRequest
}

func linkTarget(file, text string) string {
	if text == "" || len(text) > maxLinkTarget || strings.ContainsFunc(text, unicode.IsControl) {
		return ""
	}
	if target := path.Join(path.Dir(file), text); target != file && target != "." && fs.ValidPath(target) {
		return target
	}
	return ""
}

func publicFile(ctx context.Context, s *providergithub.Session, at fetch) (text string, err error) {
	body, err := s.Public.File(ctx, at.owner, at.repo, at.commit, at.path)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, body.Close()) }()
	return readLimited(body)
}

func (l *tagList) addPublic(refs map[string]string) {
	for _, name := range slices.Sorted(maps.Keys(refs)) {
		tag, isTag := strings.CutPrefix(name, tagPrefix)
		commit := commitOf(refs, name)
		if best, pinned := l.pins[commit]; isTag && pinned && !strings.HasSuffix(tag, peeled) {
			l.pins[commit] = model.MoreSpecificTag(best, tag)
		}
	}
	l.done = true
}
