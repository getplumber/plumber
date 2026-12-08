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

// timeout is how long a request may take, connection and body included, so
// a provider that stalls ends the run with an error.
const timeout = 60 * time.Second

// Client reads one project through the REST API of its GitLab instance, with
// client-go's typed services, which retry a request GitLab throttles (429).
type Client struct {
	log    zerolog.Logger // gets the fetched commit (debug)
	host   string         // the instance, such as gitlab.com
	path   string         // namespace/project, with its subgroups
	branch string         // empty for the default branch

	// URL is the instance, such as https://gitlab.com.
	URL string
	// Token authenticates the requests; empty means the one of the
	// environment (see token).
	Token string
	// HTTP is the client the requests go through; nil means one that gives
	// up after timeout.
	HTTP *http.Client
}

// NewClient returns the client of the project at path on the instance host,
// at branch, or at the default branch when branch is empty, which logs to
// log. Fetch reads the token from the environment.
func NewClient(log zerolog.Logger, host, path, branch string) *Client {
	return &Client{log: log, URL: "https://" + host, host: host, path: path, branch: branch}
}

func (c *Client) String() string { return c.host + "/" + c.path }

// Fetch returns the CI configuration of the client's project at its branch,
// or at the default branch when the branch is empty. It asks for the project,
// then the branch, which the branches API can't mistake for a tag of the same
// name, then the CI file at the branch's commit: three requests through
// client-go's typed services.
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
		return s, nil // no CI configuration file
	case err != nil:
		return nil, fmt.Errorf("read the CI configuration of %s: %w", c.path, err)
	}
	s.Files[CIConfigPath] = raw
	return s, nil
}

// token returns the client's Token, or else the token of GITLAB_TOKEN, whatever the instance.
func (c *Client) token() (string, error) {
	if tok := cmp.Or(c.Token, os.Getenv("GITLAB_TOKEN")); tok != "" {
		return tok, nil
	}
	return "", errors.New("GitLab needs a token: export GITLAB_TOKEN")
}

// gitlabClient returns the client-go client of the instance, with the token.
func (c *Client) gitlabClient() (*gitlab.Client, error) {
	tok, err := c.token()
	if err != nil {
		return nil, err
	}
	return gitlab.NewClient(tok, gitlab.WithBaseURL(c.URL), gitlab.WithHTTPClient(cmp.Or(c.HTTP, &http.Client{Timeout: timeout})))
}
