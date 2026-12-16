package gitlab

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/rs/zerolog"
	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/v1/internal/git"
	"github.com/getplumber/plumber/v1/internal/provider"
)

const timeout = 60 * time.Second

type Client struct {
	log  zerolog.Logger
	host string
	path string
	ref  string

	URL      string
	Token    string
	HTTP     *http.Client
	CloneURL string

	clone *git.Clone
	root  *os.Root
}

func New(log zerolog.Logger, host, path, ref string) (*Client, error) {
	if !strings.Contains(path, "/") || slices.Contains(strings.Split(path, "/"), "-") {
		return nil, fmt.Errorf("a GitLab target is group/project, with any subgroups (got %q on %s)", path, host)
	}
	return &Client{log: log, URL: "https://" + host, host: host, path: path, ref: ref}, nil
}

func (c *Client) String() string { return c.host + "/" + c.path }

func (c *Client) resolve(ctx context.Context, gl *gitlab.Client) (string, error) {
	p, _, err := gl.Projects.GetProject(c.path, nil, gitlab.WithContext(ctx))
	switch {
	case errors.Is(err, gitlab.ErrNotFound):
		return "", fmt.Errorf("project %s not found, or the token can't read it", c.path)
	case err != nil:
		return "", fmt.Errorf("read %s: %w", c.path, err)
	case c.ref == "" && p.DefaultBranch == "":
		return "", fmt.Errorf("project %s has no commit on its default branch", c.path)
	}
	commit, _, err := gl.Commits.GetCommit(c.path, cmp.Or(c.ref, p.DefaultBranch), nil, gitlab.WithContext(ctx))
	switch {
	case errors.Is(err, gitlab.ErrNotFound) && c.ref != "":
		return "", fmt.Errorf("project %s has no ref %s", c.path, c.ref)
	case errors.Is(err, gitlab.ErrNotFound):
		return "", fmt.Errorf("project %s has no commit on its default branch", c.path)
	case err != nil:
		return "", fmt.Errorf("read %s: %w", c.path, err)
	}
	return commit.ID, nil
}

func (*Client) Name() string {
	return provider.GitLab
}

func (c *Client) cloneURL() string {
	return cmp.Or(c.CloneURL, "https://"+c.host+"/"+c.path+".git")
}

func (c *Client) Files(ctx context.Context, paths []string) (fs.FS, error) {
	tok, err := c.token()
	if err != nil {
		return nil, err
	}
	gl, err := c.gitlabClient(tok)
	if err != nil {
		return nil, err
	}
	sha, err := c.resolve(ctx, gl)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	c.clone, err = git.SparseClone(ctx, c.cloneURL(), sha, git.Auth{User: "oauth2", Token: tok}, paths)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", c.path, err)
	}
	c.log.Debug().Str("target", c.String()).Str("commit", sha).Dur("took", time.Since(start)).Msg("cloned")
	c.root, err = os.OpenRoot(c.clone.Dir())
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", c.path, err)
	}
	return c.root.FS(), nil
}

func (c *Client) Close() error {
	var errs []error
	if c.root != nil {
		errs = append(errs, c.root.Close())
	}
	if c.clone != nil {
		errs = append(errs, c.clone.Close())
	}
	return errors.Join(errs...)
}

func (c *Client) token() (string, error) {
	if tok := cmp.Or(c.Token, os.Getenv("GITLAB_TOKEN")); tok != "" {
		return tok, nil
	}
	return "", errors.New("GitLab needs a token: export GITLAB_TOKEN")
}

func (c *Client) gitlabClient(tok string) (*gitlab.Client, error) {
	return gitlab.NewClient(tok, gitlab.WithBaseURL(c.URL), gitlab.WithHTTPClient(cmp.Or(c.HTTP, &http.Client{Timeout: timeout})))
}
