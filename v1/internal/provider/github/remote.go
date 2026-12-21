package github

import (
	"cmp"
	"context"

	ghapi "github.com/cli/go-gh/v2/pkg/api"

	"github.com/getplumber/plumber/v1/internal/git"
)

func (c *Client) Remote(ctx context.Context) (git.Remote, error) {
	tok, err := c.token()
	if err != nil {
		return git.Remote{}, err
	}
	rest, err := ghapi.NewRESTClient(c.options(tok))
	if err != nil {
		return git.Remote{}, err
	}
	sha, err := c.resolve(ctx, rest)
	if err != nil {
		return git.Remote{}, err
	}
	return git.Remote{URL: c.cloneURL(), Commit: sha, Auth: git.Auth{User: "x-access-token", Token: tok}}, nil
}

func (*Client) Close() error {
	return nil
}

func (c *Client) cloneURL() string {
	return cmp.Or(c.CloneURL, "https://"+c.host+"/"+c.owner+"/"+c.repo+".git")
}
