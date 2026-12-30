// Package gitlab connects to the GitLab API.
package gitlab

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
	gitlab "gitlab.com/gitlab-org/api/client-go"
	"golang.org/x/time/rate"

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

	requests provider.Requests
	mu       sync.Mutex
	sess     *Session
}

type Session struct {
	API     *gitlab.Client
	HTTP    *http.Client
	Project *gitlab.Project
	SHA     string
	Host    string
	Path    string
	URL     string
	token   string
}

func (c *Client) Session(ctx context.Context) (*Session, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sess != nil {
		return c.sess, nil
	}
	tok, err := c.readToken()
	if err != nil {
		return nil, err
	}
	hc := c.httpClient()
	gl, err := gitlab.NewClient(tok, gitlab.WithBaseURL(c.URL), gitlab.WithHTTPClient(hc), gitlab.WithCustomLimiter(rate.NewLimiter(rate.Inf, 0)))
	if err != nil {
		return nil, err
	}
	s := &Session{API: gl, HTTP: hc, Host: c.host, Path: c.path, URL: c.URL, token: tok}
	if s.Project, s.SHA, err = s.resolve(ctx, c.ref); err != nil {
		return nil, err
	}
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

func (s *Session) resolve(ctx context.Context, ref string) (*gitlab.Project, string, error) {
	var commit *gitlab.Commit
	var commitErr error
	readCommit := func(ref string) {
		commit, _, commitErr = s.API.Commits.GetCommit(s.Path, ref, nil, gitlab.WithContext(ctx))
	}
	var wg sync.WaitGroup
	if ref != "" {
		wg.Go(func() { readCommit(ref) })
	}
	p, _, err := s.API.Projects.GetProject(s.Path, nil, gitlab.WithContext(ctx))
	wg.Wait()
	switch {
	case errors.Is(err, gitlab.ErrNotFound):
		return nil, "", fmt.Errorf("project %s not found, or the token can't read it", s.Path)
	case err != nil:
		return nil, "", fmt.Errorf("read %s: %w", s.Path, err)
	case ref == "" && p.DefaultBranch == "":
		return nil, "", fmt.Errorf("project %s has no commit on its default branch", s.Path)
	case ref == "":
		readCommit(p.DefaultBranch)
	}
	switch {
	case errors.Is(commitErr, gitlab.ErrNotFound) && ref != "":
		return nil, "", fmt.Errorf("project %s has no ref %s: check that it's pushed", s.Path, ref)
	case errors.Is(commitErr, gitlab.ErrNotFound):
		return nil, "", fmt.Errorf("project %s has no commit on its default branch", s.Path)
	case commitErr != nil:
		return nil, "", fmt.Errorf("read %s: %w", s.Path, commitErr)
	}
	return p, commit.ID, nil
}

func (*Client) Name() string {
	return provider.GitLab
}

func (c *Client) readToken() (string, error) {
	if tok := cmp.Or(c.Token, os.Getenv("GITLAB_TOKEN")); tok != "" {
		return tok, nil
	}
	return "", errors.New("GitLab needs a token: export GITLAB_TOKEN")
}

func (c *Client) httpClient() *http.Client {
	hc := *cmp.Or(c.HTTP, &http.Client{Timeout: timeout})
	hc.Transport = c.requests.Transport(c.log, cmp.Or(hc.Transport, http.DefaultTransport))
	return &hc
}
