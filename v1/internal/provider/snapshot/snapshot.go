// Package snapshot holds the files of one commit that a run reads, as the
// provider API returned them.
package snapshot

import (
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
)

// Snapshot is the files a provider fetched at one commit.
type Snapshot struct {
	// Commit is the hash of the commit the files come from.
	Commit string
	// Files are the contents by slash-separated path from the repository
	// root. A file the run asked for and the commit doesn't have is absent.
	Files map[string][]byte
}

// ReadFile returns the content of the file at name. A file the snapshot
// doesn't hold is an error that matches fs.ErrNotExist.
func (s *Snapshot) ReadFile(name string) ([]byte, error) {
	data, ok := s.Files[name]
	if !ok {
		return nil, fmt.Errorf("read %s: %w", name, fs.ErrNotExist)
	}
	return data, nil
}

// ReadDir returns the paths of the files directly in dir whose base name
// matches pattern (path.Match syntax), sorted.
func (s *Snapshot) ReadDir(dir, pattern string) ([]string, error) {
	var paths []string
	for _, p := range slices.Sorted(maps.Keys(s.Files)) {
		if path.Dir(p) != dir {
			continue
		}
		ok, err := path.Match(pattern, path.Base(p))
		if err != nil {
			return nil, fmt.Errorf("match %q: %w", pattern, err)
		}
		if ok {
			paths = append(paths, p)
		}
	}
	return paths, nil
}
