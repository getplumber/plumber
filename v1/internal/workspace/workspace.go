// Package workspace gives the files of a run, from the working directory or from a sparse clone.
package workspace

import (
	"context"
	"fmt"
	"io/fs"
)

type Workspace interface {
	fmt.Stringer
	Files(ctx context.Context, paths []string) (fs.FS, error)
	Fetch(ctx context.Context, globs []string) (refused []string, err error)
	Tracked(ctx context.Context, paths []string) []string
	Close() error
}
