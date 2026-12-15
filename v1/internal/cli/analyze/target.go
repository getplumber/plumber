package analyze

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/gitrepo"
)

type target struct {
	host, path string
}

var defaultPorts = map[string]string{"https": "443", "http": "80"}

func parseTarget(s string) (target, error) {
	s, _, _ = strings.Cut(s, "#")
	s, _, _ = strings.Cut(s, "?")
	if scheme, rest, ok := strings.Cut(s, "://"); ok {
		rest, _ = withoutUser(rest)
		shown := scheme + "://" + rest
		scheme = strings.ToLower(scheme)
		if scheme != "https" && scheme != "http" && scheme != "ssh" {
			return target{}, fmt.Errorf("a target's scheme is https://, http:// or ssh:// (got %q)", shown)
		}
		authority, path, _ := strings.Cut(rest, "/")
		if host, port, ok := strings.Cut(authority, ":"); ok && (scheme == "ssh" || port == defaultPorts[scheme]) {
			authority = host
		}
		return splitTarget(authority+"/"+path, shown, false)
	}
	s, user := withoutUser(s)
	rest := s
	if host, path, ok := strings.Cut(s, ":"); ok && !strings.Contains(host, "/") && (user || !startsWithPort(path)) {
		rest = host + "/" + path
	}
	return splitTarget(rest, s, true)
}

func splitTarget(rest, shown string, needDot bool) (target, error) {
	rest = strings.TrimSuffix(strings.TrimSuffix(rest, "/"), ".git")
	host, path, ok := strings.Cut(rest, "/")
	if !ok || host == "" || needDot && !strings.Contains(host, ".") || slices.Contains(strings.Split(path, "/"), "") {
		return target{}, fmt.Errorf("a target is <host>/<path>, such as github.com/owner/repo (got %q)", shown)
	}
	return target{host: strings.TrimPrefix(strings.ToLower(host), "www."), path: path}, nil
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

func originTarget(dir string) (target, string, error) {
	repo, err := gitrepo.Open(dir)
	if errors.Is(err, gitrepo.ErrNotClone) {
		return target{}, "", fmt.Errorf("no target given, and %s isn't a git clone: give a target, such as github.com/owner/repo", dir)
	}
	if err != nil {
		return target{}, "", err
	}
	url, err := repo.Origin()
	if errors.Is(err, gitrepo.ErrNoOrigin) {
		return target{}, "", fmt.Errorf("no target given, and the clone at %s has no origin remote: give a target", dir)
	}
	if err != nil {
		return target{}, "", err
	}
	t, err := parseTarget(url)
	if err != nil {
		return target{}, "", fmt.Errorf("the origin remote of %s isn't a target: %w", dir, err)
	}
	sha, err := repo.Head()
	if errors.Is(err, gitrepo.ErrNoCommit) {
		return target{}, "", fmt.Errorf("no target given, and the clone at %s has no commit: give a target", dir)
	}
	if err != nil {
		return target{}, "", err
	}
	return t, sha, nil
}
