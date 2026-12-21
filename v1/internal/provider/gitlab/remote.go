package gitlab

import (
	"cmp"
	"context"

	"github.com/getplumber/plumber/v1/internal/git"
)

func (c *Client) Remote(ctx context.Context) (git.Remote, error) {
	s, err := c.Session(ctx)
	if err != nil {
		return git.Remote{}, err
	}
	return git.Remote{URL: c.cloneURL(), Commit: s.SHA, Auth: git.Auth{User: "oauth2", Token: s.token}}, nil
}

func (c *Client) Close() error {
	c.log.Debug().Msgf("%s: %d API requests sent", c.String(), c.requests.Load())
	return nil
}

func (c *Client) cloneURL() string {
	return cmp.Or(c.CloneURL, "https://"+c.host+"/"+c.path+".git")
}
