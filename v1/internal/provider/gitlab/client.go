package gitlab

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/rs/zerolog"
	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/v1/internal/provider/snapshot"
)

const timeout = 60 * time.Second

type Client struct {
	log    zerolog.Logger
	host   string
	path   string
	branch string

	URL   string
	Token string
	HTTP  *http.Client
}

func NewClient(log zerolog.Logger, host, path, branch string) *Client {
	return &Client{log: log, URL: "https://" + host, host: host, path: path, branch: branch}
}

func (c *Client) String() string { return c.host + "/" + c.path }

func (c *Client) Fetch(ctx context.Context) (*snapshot.Snapshot, error) {
	gl, err := c.gitlabClient()
	if err != nil {
		return nil, err
	}
	p, _, err := gl.Projects.GetProject(c.path, nil, gitlab.WithContext(ctx))
	switch {
	case errors.Is(err, gitlab.ErrNotFound):
		return nil, fmt.Errorf("project %s not found, or the token can't read it", c.path)
	case err != nil:
		return nil, fmt.Errorf("read the CI configuration of %s: %w", c.path, err)
	case c.branch == "" && p.DefaultBranch == "":
		return nil, fmt.Errorf("project %s has no commit on its default branch", c.path)
	}
	b, _, err := gl.Branches.GetBranch(c.path, cmp.Or(c.branch, p.DefaultBranch), gitlab.WithContext(ctx))
	switch {
	case errors.Is(err, gitlab.ErrNotFound) && c.branch != "":
		return nil, fmt.Errorf("project %s has no branch %s", c.path, c.branch)
	case errors.Is(err, gitlab.ErrNotFound):
		return nil, fmt.Errorf("project %s has no commit on its default branch", c.path)
	case err != nil:
		return nil, fmt.Errorf("read the CI configuration of %s: %w", c.path, err)
	case b.Commit == nil:
		return nil, fmt.Errorf("read the CI configuration of %s: branch %s has no commit", c.path, b.Name)
	}
	s := &snapshot.Snapshot{Commit: b.Commit.ID, Files: map[string][]byte{}}
	c.log.Debug().Str("target", c.String()).Str("commit", s.Commit).Msg("fetched")
	raw, _, err := gl.RepositoryFiles.GetRawFile(c.path, CIConfigPath, &gitlab.GetRawFileOptions{Ref: new(s.Commit)}, gitlab.WithContext(ctx))
	switch {
	case errors.Is(err, gitlab.ErrNotFound):
		return s, nil
	case err != nil:
		return nil, fmt.Errorf("read the CI configuration of %s: %w", c.path, err)
	}
	s.Files[CIConfigPath] = raw
	return s, nil
}

func (c *Client) token() (string, error) {
	if tok := cmp.Or(c.Token, os.Getenv("GITLAB_TOKEN")); tok != "" {
		return tok, nil
	}
	return "", errors.New("GitLab needs a token: export GITLAB_TOKEN")
}

func (c *Client) gitlabClient() (*gitlab.Client, error) {
	tok, err := c.token()
	if err != nil {
		return nil, err
	}
	return gitlab.NewClient(tok, gitlab.WithBaseURL(c.URL), gitlab.WithHTTPClient(cmp.Or(c.HTTP, &http.Client{Timeout: timeout})))
}
