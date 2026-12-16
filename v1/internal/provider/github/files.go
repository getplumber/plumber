package github

import (
	"context"
	"io/fs"
	"net/http"
	"net/url"
	"os"

	"github.com/getplumber/plumber/v1/internal/provider/clone"
)

func (*Client) Name() string { return "github" }

func (c *Client) Files(ctx context.Context, patterns []string) (fs.FS, error) {
	rest, _, _, err := c.apiClients()
	if err != nil {
		return nil, err
	}
	sha, err := c.resolve(ctx, rest)
	if err != nil {
		return nil, err
	}
	tok, err := c.token()
	if err != nil {
		return nil, err
	}
	if os.Getenv("PLUMBER_PROTO_READER") == "gogit" {
		return c.filesGoGit(ctx, sha, tok, patterns)
	}
	u := "https://" + c.host + "/" + c.owner + "/" + c.repo + ".git"
	c.clone, err = clone.Sparse(ctx, c.log, u, sha, clone.Basic("x-access-token", tok), patterns)
	if err != nil {
		return nil, err
	}
	return os.DirFS(c.clone.Dir), nil
}

func (c *Client) Close() error { return c.clone.Close() }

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
