package workspace

import (
	"context"
	"io/fs"
	"os"

	"github.com/getplumber/plumber/v1/internal/git"
)

type Dir struct {
	path string
	root *os.Root
}

func OpenDir(path string) (*Dir, error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	return &Dir{path: path, root: root}, nil
}

func (d *Dir) String() string {
	return d.path
}

func (d *Dir) Files(context.Context, []string) (fs.FS, error) {
	return d.root.FS(), nil
}

func (*Dir) Fetch(context.Context, []string) (refused []string, err error) {
	return nil, nil
}

func (d *Dir) Tracked(ctx context.Context, paths []string) []string {
	if len(paths) == 0 {
		return nil
	}
	repo, err := git.Open(ctx, d.path)
	if err != nil {
		return paths
	}
	tracked, err := repo.Tracked(ctx, paths)
	if err != nil {
		return paths
	}
	return tracked
}

func (d *Dir) Close() error {
	return d.root.Close()
}
