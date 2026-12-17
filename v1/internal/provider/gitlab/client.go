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
	"sync"
	"sync/atomic"
	"testing/fstest"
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

	clone    *git.Clone
	requests atomic.Int64
	mu       sync.Mutex
	sess     *session
}

type session struct {
	gl      *gitlab.Client
	http    *http.Client
	project *gitlab.Project
	sha     string
	repo    *repoFS
}

func (c *Client) session(ctx context.Context) (*session, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sess != nil {
		return c.sess, nil
	}
	tok, err := c.token()
	if err != nil {
		return nil, err
	}
	hc := c.httpClient()
	gl, err := gitlab.NewClient(tok, gitlab.WithBaseURL(c.URL), gitlab.WithHTTPClient(hc), gitlab.WithCustomLimiter(unlimited{}))
	if err != nil {
		return nil, err
	}
	p, sha, err := c.resolve(ctx, gl)
	if err != nil {
		return nil, err
	}
	c.sess = &session{gl: gl, http: hc, project: p, sha: sha, repo: newRepoFS(ctx, gl, c.path, sha)}
	return c.sess, nil
}

func New(log zerolog.Logger, host, path, ref string) (*Client, error) {
	if !strings.Contains(path, "/") || slices.Contains(strings.Split(path, "/"), "-") {
		return nil, fmt.Errorf("a GitLab target is group/project, with any subgroups (got %q on %s)", path, host)
	}
	return &Client{log: log, URL: "https://" + host, host: host, path: path, ref: ref}, nil
}

func (c *Client) String() string { return c.host + "/" + c.path }

func (c *Client) resolve(ctx context.Context, gl *gitlab.Client) (*gitlab.Project, string, error) {
	p, _, err := gl.Projects.GetProject(c.path, nil, gitlab.WithContext(ctx))
	switch {
	case errors.Is(err, gitlab.ErrNotFound):
		return nil, "", fmt.Errorf("project %s not found, or the token can't read it", c.path)
	case err != nil:
		return nil, "", fmt.Errorf("read %s: %w", c.path, err)
	case c.ref == "" && p.DefaultBranch == "":
		return nil, "", fmt.Errorf("project %s has no commit on its default branch", c.path)
	}
	commit, _, err := gl.Commits.GetCommit(c.path, cmp.Or(c.ref, p.DefaultBranch), nil, gitlab.WithContext(ctx))
	switch {
	case errors.Is(err, gitlab.ErrNotFound) && c.ref != "":
		return nil, "", fmt.Errorf("project %s has no ref %s", c.path, c.ref)
	case errors.Is(err, gitlab.ErrNotFound):
		return nil, "", fmt.Errorf("project %s has no commit on its default branch", c.path)
	case err != nil:
		return nil, "", fmt.Errorf("read %s: %w", c.path, err)
	}
	return p, commit.ID, nil
}

func (*Client) Name() string {
	return provider.GitLab
}

func (c *Client) cloneURL() string {
	return cmp.Or(c.CloneURL, "https://"+c.host+"/"+c.path+".git")
}

func (c *Client) Files(ctx context.Context, paths []string) (fs.FS, error) {
	s, err := c.session(ctx)
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return fstest.MapFS{}, nil
	}
	tok, err := c.token()
	if err != nil {
		return nil, err
	}
	start := time.Now()
	c.clone, err = git.SparseClone(ctx, c.cloneURL(), s.sha, git.Auth{User: "oauth2", Token: tok}, paths)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", c.path, err)
	}
	c.log.Debug().Str("target", c.String()).Str("commit", s.sha).Dur("took", time.Since(start)).Msg("cloned")
	return c.clone.FS(), nil
}

func (c *Client) Close() error {
	c.log.Debug().Msgf("%s: %d API requests sent", c.String(), c.requests.Load())
	if c.clone == nil {
		return nil
	}
	return c.clone.Close()
}

func (c *Client) token() (string, error) {
	if tok := cmp.Or(c.Token, os.Getenv("GITLAB_TOKEN")); tok != "" {
		return tok, nil
	}
	return "", errors.New("GitLab needs a token: export GITLAB_TOKEN")
}

func (c *Client) httpClient() *http.Client {
	hc := *cmp.Or(c.HTTP, &http.Client{Timeout: timeout})
	hc.Transport = counter{rt: cmp.Or(hc.Transport, http.DefaultTransport), n: &c.requests}
	return &hc
}
