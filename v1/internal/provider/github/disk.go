package github

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/getplumber/plumber/v1/internal/provider/snapshot"
)

type Disk struct {
	root string
}

func (d *Disk) Fetch(context.Context) (*snapshot.Snapshot, error) {
	root, err := os.OpenRoot(d.root)
	if err != nil {
		return nil, fmt.Errorf("open the clone at %s: %w", d.root, err)
	}
	s, err := readWorkflows(root)
	err = errors.Join(err, root.Close())
	if err != nil {
		return nil, err
	}
	return s, nil
}

func readWorkflows(root *os.Root) (*snapshot.Snapshot, error) {
	s := &snapshot.Snapshot{Files: map[string][]byte{}}
	entries, err := fs.ReadDir(root.FS(), WorkflowsDir)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", WorkflowsDir, err)
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !isWorkflowFile(e.Name()) {
			continue
		}
		p := WorkflowsDir + "/" + e.Name()
		data, err := root.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", p, err)
		}
		s.Files[p] = data
	}
	return s, nil
}
