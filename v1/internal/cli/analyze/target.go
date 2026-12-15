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

func parseTarget(s, defaultHost string) (target, error) {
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
	if host, path, ok := strings.Cut(s, ":"); ok && !strings.Contains(host, "/") && (user || !startsWithPort(path)) {
		return splitTarget(host+"/"+path, s, true)
	}
	if defaultHost == "" {
		return target{}, errShape(s)
	}
	return pathTarget(s, defaultHost, user)
}

func pathTarget(s, host string, user bool) (target, error) {
	path := strings.TrimSuffix(strings.TrimSuffix(s, "/"), ".git")
	first, _, _ := strings.Cut(path, "/")
	if user || namesHost(first) {
		return target{}, fmt.Errorf("a target names its host with a URL: write %q", "https://"+s)
	}
	if segments := strings.Split(path, "/"); len(segments) < 2 || slices.Contains(segments, "") {
		return target{}, errShape(s)
	}
	return target{host: host, path: path}, nil
}

func namesHost(segment string) bool {
	segment = strings.ToLower(segment)
	return segment == "github.com" || segment == "gitlab.com" || strings.HasPrefix(segment, "www.") ||
		strings.HasSuffix(segment, ".ghe.com") || strings.Contains(segment, ":")
}

func splitTarget(rest, shown string, needDot bool) (target, error) {
	rest = strings.TrimSuffix(strings.TrimSuffix(rest, "/"), ".git")
	host, path, ok := strings.Cut(rest, "/")
	if !ok || host == "" || needDot && !strings.Contains(host, ".") || slices.Contains(strings.Split(path, "/"), "") {
		return target{}, errShape(shown)
	}
	return target{host: strings.TrimPrefix(strings.ToLower(host), "www."), path: path}, nil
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

func originTarget(dir string) (target, string, error) {
	repo, err := gitrepo.Open(dir)
	if errors.Is(err, gitrepo.ErrNotClone) {
		return target{}, "", fmt.Errorf("no target given, and %s isn't a git clone: give a target, such as owner/repo", dir)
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
	t, err := parseTarget(url, "")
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
