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
	dir  string
	root *os.Root
}

func SparseClone(ctx context.Context, remote Remote, paths []string) (*Clone, error) {
	dir, err := os.MkdirTemp("", "plumber-clone-")
	if err != nil {
		return nil, fmt.Errorf("clone %s: %w", remote.URL, err)
	}
	env := environ(configVariable, remote.Auth.env()...)
	git := func(args ...string) (string, error) {
		out, gitErr := run(ctx, dir, env, []string{dir}, args...)
		if gitErr != nil {
			return "", fmt.Errorf("git %s: %w", args[0], gitErr)
		}
		return out, nil
	}
	if err = checkout(dir, git, remote, paths); err != nil {
		err = fmt.Errorf("clone %s at %s: %w", remote.URL, remote.Commit, err)
		return nil, errors.Join(err, os.RemoveAll(dir))
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("clone %s: %w", remote.URL, err), os.RemoveAll(dir))
	}
	return &Clone{dir: dir, root: root}, nil
}

func checkout(dir string, git func(args ...string) (string, error), remote Remote, paths []string) error {
	var tree string
	for _, step := range [][]string{
		{"init", "-q"},
		{"fetch", "-q", "--no-tags", "--depth", "1", "--filter=blob:none", remote.URL, remote.Commit},
		append([]string{"sparse-checkout", "set", "--no-cone", "--"}, paths...),
		{"ls-tree", "-r", "-z", "FETCH_HEAD"},
	} {
		var err error
		if tree, err = git(step...); err != nil {
			return err
		}
	}
	patterns := strings.Join(slices.Concat(paths, symlinks(tree)), "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, ".git", "info", "sparse-checkout"), []byte(patterns), 0o600); err != nil {
		return err
	}
	_, err := git("checkout", "-q", "FETCH_HEAD")
	return err
}

var patternEscaper = strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`, " ", `\ `)

func symlinks(tree string) []string {
	var patterns []string
	for line := range strings.SplitSeq(tree, "\x00") {
		entry, file, _ := strings.Cut(line, "\t")
		if strings.HasPrefix(entry, "120000 ") && !strings.Contains(file, "\n") {
			patterns = append(patterns, "/"+patternEscaper.Replace(file))
		}
	}
	return patterns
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
