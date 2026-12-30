// Package git runs the git binary: it opens the local clone and makes the sparse clone of a remote run.
package git

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var (
	ErrNoGit    = errors.New("git isn't installed")
	ErrNotClone = errors.New("not a git clone")
	ErrNoOrigin = errors.New("no origin remote")
	ErrNoCommit = errors.New("no commit")
)

var credentials = regexp.MustCompile(`://[^/@\s]+@`)

var scrubbed = []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"}

func redact(s string) string {
	return credentials.ReplaceAllString(s, "://***@")
}

type exitError struct {
	code   int
	stderr string
}

func (e *exitError) Error() string {
	return fmt.Sprintf("exit status %d: %s", e.code, e.stderr)
}

func environ(drop func(name string) bool, extra ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if !slices.Contains(scrubbed, name) && (drop == nil || !drop(name)) {
			env = append(env, kv)
		}
	}
	return append(env, append([]string{"GIT_TERMINAL_PROMPT=0", "LC_ALL=C"}, extra...)...)
}

func run(ctx context.Context, dir string, env, safe []string, args ...string) (string, error) {
	full := []string{"-C", dir}
	for _, d := range safe {
		full = append(full, "-c", "safe.directory="+d)
	}
	cmd := exec.CommandContext(ctx, "git", append(full, args...)...) //nolint:gosec // git is fixed, and its arguments are paths and refs plumber passes as arguments, never through a shell
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if errors.Is(err, exec.ErrNotFound) {
		return "", ErrNoGit
	}
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		return "", &exitError{code: exit.ExitCode(), stderr: redact(strings.TrimSpace(stderr.String()))}
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(stdout.String()), nil
}

func code(err error) int {
	if e, ok := errors.AsType[*exitError](err); ok {
		return e.code
	}
	return 0
}

type Repo struct {
	root string
}

func Open(ctx context.Context, dir string) (*Repo, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("open the clone at %s: %w", dir, err)
	}
	var safe []string
	for d := abs; ; d = filepath.Dir(d) {
		safe = append(safe, d)
		if filepath.Dir(d) == d {
			break
		}
	}
	root, err := run(ctx, abs, environ(nil), safe, "rev-parse", "--show-toplevel")
	switch {
	case errors.Is(err, ErrNoGit):
		return nil, err
	case code(err) != 0:
		return nil, fmt.Errorf("%w: %w", ErrNotClone, err)
	case err != nil:
		return nil, fmt.Errorf("open the clone at %s: %w", dir, err)
	case root == "":
		return nil, fmt.Errorf("%w: %s has no working tree", ErrNotClone, dir)
	}
	return &Repo{root: root}, nil
}

func (r *Repo) Root() string {
	return r.root
}

func (r *Repo) git(ctx context.Context, args ...string) (string, error) {
	return run(ctx, r.root, environ(nil), []string{r.root}, args...)
}

func (r *Repo) Origin(ctx context.Context) (string, error) {
	url, err := r.git(ctx, "remote", "get-url", "origin")
	if code(err) == 2 || err == nil && url == "" {
		return "", ErrNoOrigin
	}
	if err != nil {
		return "", fmt.Errorf("read the origin remote: %w", err)
	}
	return url, nil
}

func (r *Repo) Head(ctx context.Context) (string, error) {
	sha, err := r.git(ctx, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	if code(err) == 1 {
		return "", ErrNoCommit
	}
	if err != nil {
		return "", fmt.Errorf("read HEAD: %w", err)
	}
	return sha, nil
}

func (r *Repo) Tracked(ctx context.Context, paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	out, err := r.git(ctx, append([]string{"--literal-pathspecs", "ls-files", "-z", "--"}, paths...)...)
	if err != nil {
		return nil, fmt.Errorf("list the tracked files: %w", err)
	}
	return strings.FieldsFunc(out, func(c rune) bool { return c == 0 }), nil
}
