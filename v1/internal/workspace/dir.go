package workspace

import (
	"context"
	"io/fs"
	"os"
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

func (d *Dir) Close() error {
	return d.root.Close()
}
