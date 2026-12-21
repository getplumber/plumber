package gitlab

import (
	"context"
	"errors"
	"regexp"

	gitlab "gitlab.com/gitlab-org/api/client-go"
	"golang.org/x/sync/errgroup"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/pkg/config"
)

const componentType = "component"

var commitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

type pin struct {
	project, ref string
}

type refKinds struct {
	branch, tag bool
}

func pinOf(inc model.Include) (pin, bool) {
	p := pin{inc.Project, inc.Ref}
	switch {
	case p.project == "", p.ref == "", p.ref == "latest", p.ref == "HEAD", commitSHA.MatchString(p.ref):
		return pin{}, false
	}
	return p, true
}

func (r *reader) collisions(ctx context.Context, includes []model.Include) {
	index := map[pin]int{}
	var pins []pin
	at := make([]int, len(includes))
	for i, inc := range includes {
		at[i] = -1
		p, ok := pinOf(inc)
		if !ok {
			continue
		}
		n, seen := index[p]
		if !seen {
			n = len(pins)
			index[p] = n
			pins = append(pins, p)
		}
		at[i] = n
	}
	found := make([]refKinds, len(pins))
	var g errgroup.Group
	g.SetLimit(parallelReads)
	for i, p := range pins {
		g.Go(func() error {
			var err error
			if found[i], err = r.refKinds(ctx, p); err != nil {
				r.log.Warn().Msgf("%s: the ref %s of %s isn't checked for a tag and a branch of the same name: %v", config.AnalyzerGitLab, p.ref, p.project, err)
			}
			return nil
		})
	}
	_ = g.Wait() //nolint:errcheck // no check returns an error: each one logs its own
	for i, n := range at {
		if n >= 0 {
			includes[i].Branch, includes[i].Tag = found[n].branch, found[n].tag
		}
	}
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
