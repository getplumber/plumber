package snapshot

import (
	"io/fs"
	"maps"
	"path"
	"slices"
)

type Snapshot struct {
	Commit string
	Files  map[string][]byte
}

func (s *Snapshot) ReadFile(name string) ([]byte, error) {
	data, ok := s.Files[name]
	if !ok {
		return nil, &fs.PathError{Op: "read", Path: name, Err: fs.ErrNotExist}
	}
	return data, nil
}

func (s *Snapshot) ReadDir(dir string) []string {
	var paths []string
	for _, p := range slices.Sorted(maps.Keys(s.Files)) {
		if path.Dir(p) == dir {
			paths = append(paths, p)
		}
	}
	return paths
}
