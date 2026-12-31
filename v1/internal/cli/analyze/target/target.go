// Package target finds which repository a run analyzes, and on which forge.
package target

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/git"
)

type Target struct {
	Host, Path string
}

var hostsOnPort443 = map[string]string{"ssh.github.com": "github.com", "altssh.gitlab.com": "gitlab.com"}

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
	_, exact := ProviderOf(segment)
	return exact || strings.HasPrefix(strings.ToLower(segment), "www.") || strings.Contains(segment, ":")
}

func splitTarget(rest, shown string, needDot bool) (Target, error) {
	rest = strings.TrimSuffix(strings.TrimSuffix(rest, "/"), ".git")
	host, path, ok := strings.Cut(rest, "/")
	if !ok || host == "" || needDot && !strings.Contains(host, ".") || slices.Contains(strings.Split(path, "/"), "") {
		return Target{}, errShape(shown)
	}
	host = strings.TrimPrefix(strings.ToLower(host), "www.")
	return Target{Host: cmp.Or(hostsOnPort443[host], host), Path: path}, nil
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

func Origin(ctx context.Context, dir string) (Target, string, error) {
	repo, err := git.Open(ctx, dir)
	switch {
	case errors.Is(err, git.ErrNoGit):
		return Target{}, "", fmt.Errorf("no target given, and git isn't installed to read the clone at %s: give a target, such as owner/repo", dir)
	case errors.Is(err, git.ErrNotClone):
		return Target{}, "", fmt.Errorf("no target given, and %s isn't a git clone: give a target, such as owner/repo", dir)
	case err != nil:
		return Target{}, "", err
	}
	url, err := repo.Origin(ctx)
	switch {
	case errors.Is(err, git.ErrNoOrigin):
		return Target{}, "", fmt.Errorf("no target given, and the clone at %s has no origin remote: give a target", dir)
	case err != nil:
		return Target{}, "", err
	}
	t, err := Parse(url, "")
	if err != nil {
		return Target{}, "", fmt.Errorf("the origin remote of %s isn't a target: %w", dir, err)
	}
	sha, err := repo.Head(ctx)
	switch {
	case errors.Is(err, git.ErrNoCommit):
		return Target{}, "", fmt.Errorf("no target given, and the clone at %s has no commit: give a target", dir)
	case err != nil:
		return Target{}, "", err
	}
	return t, sha, nil
}
