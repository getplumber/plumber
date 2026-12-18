package gitlab

import (
	"context"
	"errors"
	"regexp"
	"slices"

	gitlab "gitlab.com/gitlab-org/api/client-go"
	"golang.org/x/sync/errgroup"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/pkg/config"
)

const (
	collidingRefs = "colliding_refs"
	componentType = "component"
)

var commitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

type pin struct {
	project, ref string
}

func runs(controls []policy.Control, check string) bool {
	return slices.ContainsFunc(controls, func(c policy.Control) bool {
		return slices.ContainsFunc(c.Checks, func(k policy.Check) bool { return k.Name == check })
	})
}

func (r *reader) pin(inc model.Include) (pin, bool) {
	var p pin
	switch inc.Type {
	case componentType:
		src, err := componentSource(r.s.Host, inc.Location)
		if err != nil {
			return pin{}, false
		}
		p = pin{src.project, src.ref}
	case "file":
		p = pin{inc.Project, inc.Ref}
	}
	switch {
	case p.project == "", p.ref == "", p.ref == "latest", p.ref == "HEAD", commitSHA.MatchString(p.ref):
		return pin{}, false
	}
	return p, true
}

func (r *reader) collisions(ctx context.Context, includes []model.Include) {
	var pins []pin
	for _, inc := range includes {
		if p, ok := r.pin(inc); ok && !slices.Contains(pins, p) {
			pins = append(pins, p)
		}
	}
	both := make([]bool, len(pins))
	var g errgroup.Group
	g.SetLimit(parallelReads)
	for i, p := range pins {
		g.Go(func() error {
			var err error
			if both[i], err = r.collides(ctx, p); err != nil {
				r.log.Warn().Msgf("%s: the ref %s of %s isn't checked for a tag and a branch of the same name: %v", config.AnalyzerGitLab, p.ref, p.project, err)
			}
			return nil
		})
	}
	_ = g.Wait() //nolint:errcheck // no check returns an error: each one logs its own
	for i := range includes {
		if p, ok := r.pin(includes[i]); ok {
			includes[i].Collides = both[slices.Index(pins, p)]
		}
	}
}

func (r *reader) collides(ctx context.Context, p pin) (bool, error) {
	for _, get := range []func() error{
		func() error {
			_, _, err := r.s.API.Branches.GetBranch(p.project, p.ref, gitlab.WithContext(ctx))
			return err
		},
		func() error {
			_, _, err := r.s.API.Tags.GetTag(p.project, p.ref, gitlab.WithContext(ctx))
			return err
		},
	} {
		switch err := get(); {
		case errors.Is(err, gitlab.ErrNotFound):
			return false, nil
		case err != nil:
			return false, err
		}
	}
	return true, nil
}
