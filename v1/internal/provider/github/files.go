package github

import (
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"

	"github.com/getplumber/plumber/v1/internal/provider/tree"
)

func (*Client) Name() string { return "github" }

func (c *Client) Files(ctx context.Context) (fs.FS, error) {
	rest, raw, _, err := c.apiClients()
	if err != nil {
		return nil, err
	}
	sha, err := c.resolve(ctx, rest)
	if err != nil {
		return nil, err
	}
	c.commit = sha
	var t struct {
		Tree []struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"tree"`
		Truncated bool `json:"truncated"`
	}
	if err := rest.DoWithContext(ctx, http.MethodGet, c.repoPath()+"/git/trees/"+sha+"?recursive=1", nil, &t); err != nil {
		return nil, fmt.Errorf("list the files of %s: %w", c, err)
	}
	if t.Truncated {
		c.log.Warn().Msg("the file tree is truncated: some files aren't listed")
	}
	var paths []string
	for _, e := range t.Tree {
		if e.Type == "blob" {
			paths = append(paths, e.Path)
		}
	}
	c.log.Debug().Str("commit", sha).Int("files", len(paths)).Msg("listed the tree")
	return tree.New(paths, func(name string) ([]byte, error) {
		c.log.Debug().Str("file", name).Msg("fetch")
		return c.raw(ctx, raw, name, sha)
	}), nil
}

func (c *Client) DefaultBranchProtected(ctx context.Context) (string, bool, error) {
	rest, _, _, err := c.apiClients()
	if err != nil {
		return "", false, err
	}
	var repo struct {
		DefaultBranch string `json:"default_branch"`
	}
	if err := rest.DoWithContext(ctx, http.MethodGet, c.repoPath(), nil, &repo); err != nil {
		return "", false, err
	}
	var branch struct {
		Protected bool `json:"protected"`
	}
	p := c.repoPath() + "/branches/" + (&url.URL{Path: repo.DefaultBranch}).EscapedPath()
	if err := rest.DoWithContext(ctx, http.MethodGet, p, nil, &branch); err != nil {
		return "", false, err
	}
	return repo.DefaultBranch, branch.Protected, nil
}
