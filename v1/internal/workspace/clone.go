package workspace

import (
	"context"
	"fmt"
	"io/fs"
	"testing/fstest"
	"time"

	"github.com/rs/zerolog"

	"github.com/getplumber/plumber/v1/internal/git"
)

type Source interface {
	fmt.Stringer
	Remote(ctx context.Context) (git.Remote, error)
}

type Clone struct {
	log    zerolog.Logger
	source Source
	clone  *git.Clone
}

func NewClone(log zerolog.Logger, source Source) *Clone {
	return &Clone{log: log, source: source}
}

func (c *Clone) String() string {
	return c.source.String()
}

func (c *Clone) Files(ctx context.Context, paths []string) (fs.FS, error) {
	if c.clone != nil {
		return c.clone.FS(), nil
	}
	remote, err := c.source.Remote(ctx)
	if err != nil {
		return nil, err
	}
	c.log.Info().Msgf("analyzing %s at commit %.8s", c.source, remote.Commit)
	if len(paths) == 0 {
		return fstest.MapFS{}, nil
	}
	start := time.Now()
	c.clone, err = git.SparseClone(ctx, remote, paths)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", c.source, err)
	}
	c.log.Debug().Str("target", c.source.String()).Str("commit", remote.Commit).Dur("took", time.Since(start)).Msg("cloned")
	return c.clone.FS(), nil
}

func (c *Clone) Fetch(ctx context.Context, globs []string) (refused []string, err error) {
	if c.clone == nil {
		return nil, nil
	}
	refused, err = c.clone.Fetch(ctx, globs)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", c.source, err)
	}
	return refused, nil
}

func (*Clone) Tracked(_ context.Context, paths []string) []string {
	return paths
}

func (c *Clone) Close() error {
	if c.clone == nil {
		return nil
	}
	return c.clone.Close()
}
