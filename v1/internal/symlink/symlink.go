// Package symlink finds where a repository path leads once its links are followed.
package symlink

import (
	"path"
	"strings"
)

const maxFollowed = 40

func Resolve(p string, read func(name string) (target string, ok bool)) (string, bool) {
	p = path.Clean(p)
	for range maxFollowed {
		if p == ".." || strings.HasPrefix(p, "../") || path.IsAbs(p) {
			return "", false
		}
		link, target := first(p, read)
		if link == "" {
			return p, true
		}
		if !path.IsAbs(target) {
			target = path.Join(path.Dir(link), target)
		}
		p = path.Clean(target + p[len(link):])
	}
	return "", false
}

func first(p string, read func(name string) (string, bool)) (link, target string) {
	for i := range len(p) + 1 {
		if i < len(p) && p[i] != '/' {
			continue
		}
		if to, ok := read(p[:i]); ok {
			return p[:i], to
		}
	}
	return "", ""
}
