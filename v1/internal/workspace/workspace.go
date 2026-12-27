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
