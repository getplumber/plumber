package git

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
)

type Auth struct {
	User, Token string
}

func (a Auth) env() []string {
	if a.Token == "" {
		return nil
	}
	header := "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(a.User+":"+a.Token))
	return []string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.extraHeader", "GIT_CONFIG_VALUE_0=" + header}
}

func configVariable(name string) bool {
	return name == "GIT_CONFIG_COUNT" || name == "GIT_CONFIG_PARAMETERS" ||
		strings.HasPrefix(name, "GIT_CONFIG_KEY_") || strings.HasPrefix(name, "GIT_CONFIG_VALUE_")
}

type Clone struct {
	dir  string
	root *os.Root
}

func SparseClone(ctx context.Context, url, commit string, auth Auth, paths []string) (*Clone, error) {
	dir, err := os.MkdirTemp("", "plumber-clone-")
	if err != nil {
		return nil, fmt.Errorf("clone %s: %w", url, err)
	}
	env := environ(configVariable, auth.env()...)
	steps := [][]string{
		{"init", "-q"},
		{"fetch", "-q", "--no-tags", "--depth", "1", "--filter=blob:none", url, commit},
		append([]string{"sparse-checkout", "set", "--no-cone", "--"}, paths...),
		{"checkout", "-q", "FETCH_HEAD"},
	}
	for _, step := range steps {
		if _, err = run(ctx, dir, env, []string{dir}, step...); err != nil {
			err = fmt.Errorf("clone %s at %s: git %s: %w", url, commit, step[0], err)
			return nil, errors.Join(err, os.RemoveAll(dir))
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("clone %s: %w", url, err), os.RemoveAll(dir))
	}
	return &Clone{dir: dir, root: root}, nil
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
