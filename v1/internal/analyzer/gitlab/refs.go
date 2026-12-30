package gitlab

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sync"

	gitlab "gitlab.com/gitlab-org/api/client-go"
	"golang.org/x/sync/errgroup"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/catalog"
)

const componentType = "component"

var commitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

type pin struct {
	project, ref string
}

type refKinds struct {
	branch, tag bool
}

func pinOf(inc *model.ResolvedInclude) (pin, bool) {
	p := pin{inc.Project, inc.Ref}
	switch {
	case p.project == "", p.ref == "", p.ref == "latest", p.ref == "HEAD", commitSHA.MatchString(p.ref):
		return pin{}, false
	}
	return p, true
}

func (r *reader) collisions(ctx context.Context, includes []model.ResolvedInclude) {
	found := readEach(includes, pinOf, func(p pin) refKinds {
		kinds, err := r.refKinds(ctx, p)
		if err != nil {
			r.log.Warn().Msgf("%s: the ref %s of %s isn't checked for a tag and a branch of the same name: %v", catalog.AnalyzerGitLab, p.ref, p.project, err)
			r.degraded.NotRead(fmt.Sprintf("the ref %s of %s", p.ref, p.project), reason(err))
		}
		return kinds
	})
	for i := range includes {
		if p, ok := pinOf(&includes[i]); ok {
			includes[i].Plumber.Branch, includes[i].Plumber.Tag = found[p].branch, found[p].tag
		}
	}
}

func readEach[K comparable, V any](includes []model.ResolvedInclude, keyOf func(*model.ResolvedInclude) (K, bool), read func(K) V) map[K]V {
	keys := map[K]bool{}
	for i := range includes {
		if k, ok := keyOf(&includes[i]); ok {
			keys[k] = true
		}
	}
	found := make(map[K]V, len(keys))
	var mu sync.Mutex
	var g errgroup.Group
	g.SetLimit(parallelReads)
	for k := range keys {
		g.Go(func() error {
			v := read(k)
			mu.Lock()
			found[k] = v
			mu.Unlock()
			return nil
		})
	}
	_ = g.Wait() //nolint:errcheck // no read returns an error: each one logs its own
	return found
}

func (r *reader) refKinds(ctx context.Context, p pin) (refKinds, error) {
	branch, err := exists(r.s.API.Branches.GetBranch(p.project, p.ref, gitlab.WithContext(ctx)))
	if !branch {
		return refKinds{}, err
	}
	tag, err := exists(r.s.API.Tags.GetTag(p.project, p.ref, gitlab.WithContext(ctx)))
	return refKinds{branch: true, tag: tag}, err
}

func exists[T any](_ T, _ *gitlab.Response, err error) (bool, error) {
	switch {
	case errors.Is(err, gitlab.ErrNotFound):
		return false, nil
	case err != nil:
		return false, err
	}
	return true, nil
}
