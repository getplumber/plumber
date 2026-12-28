package git

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

type Auth struct {
	User, Token string
}

func (a Auth) env() []string {
	config := [][2]string{{"http.lowSpeedLimit", "1000"}, {"http.lowSpeedTime", "60"}}
	if a.Token != "" {
		header := "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(a.User+":"+a.Token))
		config = append(config, [2]string{"http.extraHeader", header})
	}
	env := []string{"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_COUNT=" + strconv.Itoa(len(config))}
	for i, kv := range config {
		env = append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, kv[0]), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, kv[1]))
	}
	return env
}

func configVariable(name string) bool {
	return strings.HasPrefix(name, "GIT_CONFIG")
}

type Remote struct {
	URL    string
	Commit string
	Auth   Auth
}

type Clone struct {
	dir      string
	env      []string
	root     *os.Root
	files    []string
	links    map[string]string
	modules  []string
	patterns []string
	fetched  int
	searches int
}

func SparseClone(ctx context.Context, remote Remote, paths []string) (*Clone, error) {
	dir, err := os.MkdirTemp("", "plumber-clone-")
	if err != nil {
		return nil, fmt.Errorf("clone %s: %w", remote.URL, err)
	}
	c := &Clone{dir: dir, env: environ(configVariable, remote.Auth.env()...), patterns: slices.Clone(paths)}
	if err = c.checkout(ctx, remote); err != nil {
		err = fmt.Errorf("clone %s at %s: %w", remote.URL, remote.Commit, err)
		return nil, errors.Join(err, os.RemoveAll(dir))
	}
	c.root, err = os.OpenRoot(dir)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("clone %s: %w", remote.URL, err), os.RemoveAll(dir))
	}
	return c, nil
}

func (c *Clone) git(ctx context.Context, args ...string) (string, error) {
	out, err := run(ctx, c.dir, c.env, []string{c.dir}, args...)
	if err != nil {
		return "", fmt.Errorf("git %s: %w", args[0], err)
	}
	return out, nil
}

func (c *Clone) checkout(ctx context.Context, remote Remote) error {
	var tree string
	for _, step := range [][]string{
		{"init", "-q"},
		{"fetch", "-q", "--no-tags", "--depth", "1", "--filter=blob:none", remote.URL, remote.Commit},
		append([]string{"sparse-checkout", "set", "--no-cone", "--"}, c.patterns...),
		{"ls-tree", "-r", "-z", "FETCH_HEAD"},
	} {
		var err error
		if tree, err = c.git(ctx, step...); err != nil {
			return err
		}
	}
	files, links, modules := parseTree(tree)
	for _, link := range links {
		if !strings.Contains(link, "\n") {
			c.patterns = append(c.patterns, literal(link))
		}
	}
	if err := c.writePatterns(); err != nil {
		return err
	}
	if _, err := c.git(ctx, "checkout", "-q", "FETCH_HEAD"); err != nil {
		return err
	}
	c.files, c.links, c.modules = files, map[string]string{}, modules
	for _, link := range links {
		if target, err := os.Readlink(filepath.Join(c.dir, filepath.FromSlash(link))); err == nil {
			c.links[link] = filepath.ToSlash(target)
		}
	}
	return nil
}

func (c *Clone) writePatterns() error {
	file := filepath.Join(c.dir, ".git", "info", "sparse-checkout")
	return os.WriteFile(file, []byte(strings.Join(c.patterns, "\n")+"\n"), 0o600)
}

func parseTree(tree string) (files, links, modules []string) {
	for line := range strings.SplitSeq(tree, "\x00") {
		entry, file, found := strings.Cut(line, "\t")
		if !found {
			continue
		}
		switch mode, _, _ := strings.Cut(entry, " "); mode {
		case "160000":
			modules = append(modules, file)
			continue
		case "120000":
			links = append(links, file)
		}
		files = append(files, file)
	}
	slices.Sort(files)
	return files, links, modules
}

var patternEscaper = strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`, " ", `\ `)

func literal(file string) string {
	return "/" + patternEscaper.Replace(file)
}

func (c *Clone) Dir() string {
	return c.dir
}

func (c *Clone) FS() fs.FS {
	return c.root.FS()
}

func (c *Clone) Close() error {
	return errors.Join(c.root.Close(), os.RemoveAll(c.dir))
}
