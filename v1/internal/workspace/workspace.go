package workspace

import (
	"context"
	"fmt"
	"io/fs"
)

type Workspace interface {
	fmt.Stringer
	Files(ctx context.Context, paths []string) (fs.FS, error)
	Tracked(ctx context.Context, paths []string) []string
	Close() error
}
