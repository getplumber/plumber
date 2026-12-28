package git

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gobwas/glob"

	"github.com/getplumber/plumber/v1/internal/workspace/pathglob"
	"github.com/getplumber/plumber/v1/internal/workspace/symlink"
)

const (
	maxFetched  = 20_000
	maxSearches = 1_000
)

func (c *Clone) Fetch(ctx context.Context, globs []string) (refused []string, err error) {
	patterns, refused := c.absent(globs)
	if len(patterns) == 0 {
		return refused, nil
	}
	c.patterns = append(c.patterns, patterns...)
	if err := c.writePatterns(); err != nil {
		return nil, fmt.Errorf("fetch more files: %w", err)
	}
	if _, err := c.git(ctx, "sparse-checkout", "reapply"); err != nil {
		return nil, fmt.Errorf("fetch more files: %w", err)
	}
	return refused, nil
}

type request struct {
	asked string
	glob  string
}

type match struct {
	pattern string
	files   []string
	linked  []string
	refused bool
}

func (c *Clone) absent(globs []string) (patterns, refused []string) {
	queue := make([]request, 0, len(globs))
	for _, g := range globs {
		queue = append(queue, request{asked: g, glob: g})
	}
	seen := map[string]bool{}
	for ; len(queue) > 0; queue = queue[1:] {
		r := queue[0]
		folder, rest := pathglob.Split(r.glob)
		target, ok := symlink.Resolve(folder, c.link)
		if !ok {
			continue
		}
		key := pathglob.Join(target, rest)
		tooMany, again := seen[key]
		var found match
		if !again {
			found = c.search(target, rest)
			tooMany = found.refused || c.fetched+len(found.files) > maxFetched
			seen[key] = tooMany
		}
		if tooMany {
			refused = append(refused, r.asked)
			continue
		}
		c.fetched += len(found.files)
		for _, g := range found.linked {
			queue = append(queue, request{asked: r.asked, glob: g})
		}
		if slices.ContainsFunc(found.files, func(file string) bool { return !c.exists(file) }) {
			patterns = append(patterns, found.pattern)
		}
	}
	return patterns, refused
}

func (c *Clone) link(name string) (string, bool) {
	target, ok := c.links[name]
	return target, ok
}

func (c *Clone) search(target, rest string) match {
	if strings.Contains(target+rest, "\n") || c.inModule(target) {
		return match{refused: true}
	}
	if rest == "" {
		m := match{pattern: literal(target), files: c.under(target)}
		if target == "." {
			m.pattern = "/*"
		}
		m.linked = c.targets(m.files, "")
		return m
	}
	c.searches++
	covers, err := pathglob.Compile(pathglob.Join(target, rest))
	if err != nil || c.searches > maxSearches {
		return match{refused: true}
	}
	m := match{pattern: "/" + rest}
	if target != "." {
		m.pattern = literal(target) + "/" + rest
	}
	for _, file := range c.under(target) {
		if below(covers, file) {
			m.files = append(m.files, file)
		}
	}
	m.linked = append(c.targets(m.files, ""), c.throughLinks(target, rest)...)
	return m
}

func (c *Clone) targets(files []string, rest string) []string {
	var out []string
	for _, file := range files {
		if target, ok := c.links[file]; ok && !path.IsAbs(target) {
			out = append(out, pathglob.Join(path.Join(path.Dir(file), target), rest))
		}
	}
	return out
}

func (c *Clone) throughLinks(target, rest string) []string {
	if len(c.links) == 0 {
		return nil
	}
	var out []string
	parts := strings.Split(rest, "/")
	for i, part := range parts[:len(parts)-1] {
		start, err := pathglob.Compile(pathglob.Join(target, strings.Join(parts[:i+1], "/")))
		if err != nil {
			continue
		}
		after := parts[i+1:]
		if part == "**" {
			after = parts[i:]
		}
		var links []string
		for link := range c.links {
			if start.Match(link) {
				links = append(links, link)
			}
		}
		slices.Sort(links)
		out = append(out, c.targets(links, strings.Join(after, "/"))...)
	}
	return out
}

func (c *Clone) inModule(target string) bool {
	return slices.ContainsFunc(c.modules, func(module string) bool {
		return target == module || strings.HasPrefix(target, module+"/")
	})
}

func below(covers *glob.Pattern, file string) bool {
	for i, r := range file {
		if r == '/' && covers.Match(file[:i]) {
			return true
		}
	}
	return covers.Match(file)
}

func (c *Clone) under(target string) []string {
	if target == "." {
		return c.files
	}
	if _, ok := slices.BinarySearch(c.files, target); ok {
		return []string{target}
	}
	from, _ := slices.BinarySearch(c.files, target+"/")
	to, _ := slices.BinarySearch(c.files, target+"0")
	return c.files[from:to]
}

func (c *Clone) exists(file string) bool {
	_, err := os.Lstat(filepath.Join(c.dir, filepath.FromSlash(file)))
	return err == nil
}
