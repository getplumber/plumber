package git

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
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

type Clone struct {
	dir    string
	root   *os.Root
	url    string
	commit string
	env    []string

	mu       sync.Mutex
	patterns []string
}

func SparseClone(ctx context.Context, url, commit string, auth Auth, paths []string) (*Clone, error) {
	c, err := Fetch(ctx, url, commit, auth)
	if err != nil {
		return nil, err
	}
	if err := c.Checkout(ctx, paths...); err != nil {
		return nil, errors.Join(err, c.Close())
	}
	return c, nil
}

func Fetch(ctx context.Context, url, commit string, auth Auth) (*Clone, error) {
	dir, err := os.MkdirTemp("", "plumber-clone-")
	if err != nil {
		return nil, fmt.Errorf("clone %s: %w", url, err)
	}
	c := &Clone{dir: dir, url: url, commit: commit, env: environ(configVariable, auth.env()...)}
	for _, step := range [][]string{
		{"init", "-q"},
		{"fetch", "-q", "--no-tags", "--depth", "1", "--filter=blob:none", url, commit},
	} {
		if err = c.git(ctx, step...); err != nil {
			return nil, errors.Join(err, os.RemoveAll(dir))
		}
	}
	c.root, err = os.OpenRoot(dir)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("clone %s: %w", url, err), os.RemoveAll(dir))
	}
	return c, nil
}

func (c *Clone) Checkout(ctx context.Context, paths ...string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	added := slices.DeleteFunc(slices.Clone(paths), func(p string) bool { return slices.Contains(c.patterns, p) })
	if len(added) == 0 {
		return nil
	}
	steps := [][]string{append([]string{"sparse-checkout", "add", "--"}, added...)}
	if c.patterns == nil {
		steps = [][]string{append([]string{"sparse-checkout", "set", "--no-cone", "--"}, added...), {"checkout", "-q", "FETCH_HEAD"}}
	}
	for _, step := range steps {
		if err := c.git(ctx, step...); err != nil {
			return err
		}
	}
	c.patterns = append(c.patterns, added...)
	return nil
}

func (c *Clone) git(ctx context.Context, args ...string) error {
	if _, err := run(ctx, c.dir, c.env, []string{c.dir}, args...); err != nil {
		return fmt.Errorf("clone %s at %s: git %s: %w", c.url, c.commit, args[0], err)
	}
	return nil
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
