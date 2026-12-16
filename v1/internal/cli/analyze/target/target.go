package target

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/git"
)

type Target struct {
	Host, Path string
}

var defaultPorts = map[string]string{"https": "443", "http": "80"}

func Parse(s, defaultHost string) (Target, error) {
	s, _, _ = strings.Cut(s, "#")
	s, _, _ = strings.Cut(s, "?")
	if scheme, rest, ok := strings.Cut(s, "://"); ok {
		rest, _ = withoutUser(rest)
		shown := scheme + "://" + rest
		scheme = strings.ToLower(scheme)
		if scheme != "https" && scheme != "http" && scheme != "ssh" {
			return Target{}, fmt.Errorf("a target's scheme is https://, http:// or ssh:// (got %q)", shown)
		}
		authority, path, _ := strings.Cut(rest, "/")
		if host, port, ok := strings.Cut(authority, ":"); ok && (scheme == "ssh" || port == defaultPorts[scheme]) {
			authority = host
		}
		return splitTarget(authority+"/"+path, shown, false)
	}
	s, user := withoutUser(s)
	if host, path, ok := strings.Cut(s, ":"); ok && !strings.Contains(host, "/") && (user || !startsWithPort(path)) {
		return splitTarget(host+"/"+path, s, true)
	}
	if defaultHost == "" {
		return Target{}, errShape(s)
	}
	return pathTarget(s, defaultHost, user)
}

func pathTarget(s, host string, user bool) (Target, error) {
	path := strings.TrimSuffix(strings.TrimSuffix(s, "/"), ".git")
	first, _, _ := strings.Cut(path, "/")
	if user || namesHost(first) {
		return Target{}, fmt.Errorf("a target names its host with a URL: write %q", "https://"+s)
	}
	if segments := strings.Split(path, "/"); len(segments) < 2 || slices.Contains(segments, "") {
		return Target{}, errShape(s)
	}
	return Target{Host: host, Path: path}, nil
}

func namesHost(segment string) bool {
	segment = strings.ToLower(segment)
	return segment == "github.com" || segment == "gitlab.com" || strings.HasPrefix(segment, "www.") ||
		strings.HasSuffix(segment, ".ghe.com") || strings.Contains(segment, ":")
}

func splitTarget(rest, shown string, needDot bool) (Target, error) {
	rest = strings.TrimSuffix(strings.TrimSuffix(rest, "/"), ".git")
	host, path, ok := strings.Cut(rest, "/")
	if !ok || host == "" || needDot && !strings.Contains(host, ".") || slices.Contains(strings.Split(path, "/"), "") {
		return Target{}, errShape(shown)
	}
	return Target{Host: strings.TrimPrefix(strings.ToLower(host), "www."), Path: path}, nil
}

func errShape(s string) error {
	return fmt.Errorf("a target is owner/repo, a URL or a git remote (got %q)", s)
}

func withoutUser(s string) (string, bool) {
	authority, _, _ := strings.Cut(s, "/")
	if _, host, ok := strings.CutLast(authority, "@"); ok {
		return host + s[len(authority):], true
	}
	return s, false
}

func startsWithPort(s string) bool {
	port, _, _ := strings.Cut(s, "/")
	return port != "" && strings.Trim(port, "0123456789") == ""
}

func openOrigin(dir string) (Target, *git.Repo, error) {
	repo, err := git.Open(dir)
	if err != nil {
		return Target{}, nil, err
	}
	url, err := repo.Origin()
	if err != nil {
		return Target{}, nil, err
	}
	t, err := Parse(url, "")
	if err != nil {
		return Target{}, nil, fmt.Errorf("the origin remote of %s isn't a target: %w", dir, err)
	}
	return t, repo, nil
}

func Origin(dir string) (Target, string, error) {
	t, repo, err := openOrigin(dir)
	switch {
	case errors.Is(err, git.ErrNotClone):
		return Target{}, "", fmt.Errorf("no target given, and %s isn't a git clone: give a target, such as owner/repo", dir)
	case errors.Is(err, git.ErrNoOrigin):
		return Target{}, "", fmt.Errorf("no target given, and the clone at %s has no origin remote: give a target", dir)
	case err != nil:
		return Target{}, "", err
	}
	sha, err := repo.Head()
	if errors.Is(err, git.ErrNoCommit) {
		return Target{}, "", fmt.Errorf("no target given, and the clone at %s has no commit: give a target", dir)
	}
	if err != nil {
		return Target{}, "", err
	}
	return t, sha, nil
}

func Local(dir string) (Target, string, error) {
	t, repo, err := openOrigin(dir)
	switch {
	case errors.Is(err, git.ErrNotClone):
		return Target{}, "", fmt.Errorf("--static reads the git clone in the working directory, and %s isn't one: run it inside a clone", dir)
	case errors.Is(err, git.ErrNoOrigin):
		return Target{}, "", fmt.Errorf("--static reads the origin remote to check its host, and the clone at %s has none: add it with git remote add origin <url>", dir)
	case err != nil:
		return Target{}, "", err
	}
	return t, repo.Root(), nil
}

func Resolve(args []string, ref, defaultHost string) (Target, string, error) {
	if len(args) == 1 {
		t, err := Parse(args[0], defaultHost)
		return t, ref, err
	}
	dir, err := os.Getwd()
	if err != nil {
		return Target{}, "", fmt.Errorf("no target given, and the working directory can't be read: %w", err)
	}
	t, head, err := Origin(dir)
	if err != nil {
		return Target{}, "", err
	}
	return t, cmp.Or(ref, head), nil
}
