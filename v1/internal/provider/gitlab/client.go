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
	"golang.org/x/time/rate"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/ci/model"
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

	requests atomic.Int64
	mu       sync.Mutex
	sess     *session
}

type session struct {
	log   zerolog.Logger
	host  string
	path  string
	url   string
	token string

	gl      *gitlab.Client
	http    *http.Client
	project *gitlab.Project
	sha     string

	mu       sync.Mutex
	reads    map[source]func() ([]byte, error)
	pipeline func() *model.Pipeline
	repo     func() (*git.Clone, error)
	clone    *git.Clone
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
	gl, err := gitlab.NewClient(tok, gitlab.WithBaseURL(c.URL), gitlab.WithHTTPClient(hc), gitlab.WithCustomLimiter(rate.NewLimiter(rate.Inf, 0)))
	if err != nil {
		return nil, err
	}
	s := &session{
		log: c.log, host: c.host, path: c.path, url: c.URL, token: tok,
		gl: gl, http: hc, reads: map[source]func() ([]byte, error){},
	}
	if s.project, s.sha, err = s.resolve(ctx, c.ref); err != nil {
		return nil, err
	}
	s.pipeline = sync.OnceValue(func() *model.Pipeline { return s.readPipeline(ctx) })
	cloneURL := c.cloneURL()
	s.repo = sync.OnceValues(func() (*git.Clone, error) {
		start := time.Now()
		cl, err := git.Fetch(ctx, cloneURL, s.sha, git.Auth{User: "oauth2", Token: s.token})
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", s.path, err)
		}
		s.log.Debug().Str("target", s.host+"/"+s.path).Str("commit", s.sha).Dur("took", time.Since(start)).Msg("cloned")
		s.mu.Lock()
		s.clone = cl
		s.mu.Unlock()
		return cl, nil
	})
	c.sess = s
	return s, nil
}

func New(log zerolog.Logger, host, path, ref string) (*Client, error) {
	if !strings.Contains(path, "/") || slices.Contains(strings.Split(path, "/"), "-") {
		return nil, fmt.Errorf("a GitLab target is group/project, with any subgroups (got %q on %s)", path, host)
	}
	return &Client{log: log, URL: "https://" + host, host: host, path: path, ref: ref}, nil
}

func (c *Client) String() string { return c.host + "/" + c.path }

func (s *session) resolve(ctx context.Context, ref string) (*gitlab.Project, string, error) {
	var commit *gitlab.Commit
	var commitErr error
	readCommit := func(ref string) {
		commit, _, commitErr = s.gl.Commits.GetCommit(s.path, ref, nil, gitlab.WithContext(ctx))
	}
	var wg sync.WaitGroup
	if ref != "" {
		wg.Go(func() { readCommit(ref) })
	}
	p, _, err := s.gl.Projects.GetProject(s.path, nil, gitlab.WithContext(ctx))
	wg.Wait()
	switch {
	case errors.Is(err, gitlab.ErrNotFound):
		return nil, "", fmt.Errorf("project %s not found, or the token can't read it", s.path)
	case err != nil:
		return nil, "", fmt.Errorf("read %s: %w", s.path, err)
	case ref == "" && p.DefaultBranch == "":
		return nil, "", fmt.Errorf("project %s has no commit on its default branch", s.path)
	case ref == "":
		readCommit(p.DefaultBranch)
	}
	switch {
	case errors.Is(commitErr, gitlab.ErrNotFound) && ref != "":
		return nil, "", fmt.Errorf("project %s has no ref %s", s.path, ref)
	case errors.Is(commitErr, gitlab.ErrNotFound):
		return nil, "", fmt.Errorf("project %s has no commit on its default branch", s.path)
	case commitErr != nil:
		return nil, "", fmt.Errorf("read %s: %w", s.path, commitErr)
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
	cl, err := s.repo()
	if err != nil {
		return nil, err
	}
	if err := cl.Checkout(ctx, paths...); err != nil {
		return nil, fmt.Errorf("read %s: %w", c.path, err)
	}
	return cl.FS(), nil
}

func (c *Client) Pipeline(ctx context.Context) (*model.Pipeline, error) {
	s, err := c.session(ctx)
	if err != nil {
		return nil, err
	}
	return s.pipeline(), nil
}

func (c *Client) Close() error {
	c.log.Debug().Msgf("%s: %d API requests sent", c.String(), c.requests.Load())
	if c.sess == nil {
		return nil
	}
	c.sess.mu.Lock()
	defer c.sess.mu.Unlock()
	if c.sess.clone == nil {
		return nil
	}
	return c.sess.clone.Close()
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
