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

const (
	timeout = 60 * time.Second

	ciConfigPathQuery = "query($fullPath: ID!) { project(fullPath: $fullPath) { ciConfigPathOrDefault } }"
)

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

	Anonymous bool
}

func (c *Client) Session(ctx context.Context) (*Session, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sess != nil {
		return c.sess, nil
	}
	tok := c.readToken()
	hc := c.httpClient()
	var auth gitlab.AuthSource = gitlab.AccessTokenAuthSource{Token: tok}
	if tok == "" {
		auth = gitlab.Unauthenticated{}
		hc.Transport = rateLimit{base: hc.Transport, url: c.URL}
		c.log.Warn().Msg("no token: only public data is read. Export GITLAB_TOKEN to run every check")
	}
	gl, err := gitlab.NewAuthSourceClient(auth, gitlab.WithBaseURL(c.URL), gitlab.WithHTTPClient(hc), gitlab.WithCustomLimiter(rate.NewLimiter(rate.Inf, 0)))
	if err != nil {
		return nil, err
	}
	s := &Session{API: gl, HTTP: hc, Host: c.host, Path: c.path, URL: c.URL, token: tok, Anonymous: tok == ""}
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
	read := s.readProject
	if s.Anonymous {
		read = s.readPublicProject
	}
	p, err := read(ctx)
	wg.Wait()
	switch {
	case err != nil:
		return nil, "", err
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
		return nil, "", s.readError(commitErr)
	}
	return p, commit.ID, nil
}

func (s *Session) readProject(ctx context.Context) (*gitlab.Project, error) {
	p, _, err := s.API.Projects.GetProject(s.Path, nil, gitlab.WithContext(ctx))
	switch {
	case errors.Is(err, gitlab.ErrNotFound):
		return nil, fmt.Errorf("project %s not found, or the token can't read it", s.Path)
	case err != nil:
		return nil, s.readError(err)
	}
	return p, nil
}

func (s *Session) readPublicProject(ctx context.Context) (*gitlab.Project, error) {
	p, _, err := s.API.Projects.GetProject(s.Path, nil, gitlab.WithContext(ctx))
	switch {
	case errors.Is(err, gitlab.ErrNotFound), Forbidden(err), err == nil && p.DefaultBranch == "":
		return nil, fmt.Errorf("project %s not found, or it may be private: export GITLAB_TOKEN to read it", s.Path)
	case err != nil:
		return nil, s.readError(err)
	}
	if p.CIConfigPath, err = s.readCIConfigPath(ctx, p.PathWithNamespace); err != nil {
		return nil, s.readError(fmt.Errorf("the path of the CI file: %w", err))
	}
	return p, nil
}

func (s *Session) readCIConfigPath(ctx context.Context, fullPath string) (string, error) {
	var data struct {
		Project *struct {
			Path string `json:"ciConfigPathOrDefault"`
		} `json:"project"`
	}
	if err := s.Query(ctx, ciConfigPathQuery, fullPath, &data); err != nil {
		return "", err
	}
	if data.Project == nil {
		return "", errors.New("GitLab gave no answer")
	}
	return data.Project.Path, nil
}

func (s *Session) readError(err error) error {
	return fmt.Errorf("read %s: %w", s.Path, err)
}

func (*Client) Name() string {
	return provider.GitLab
}

func (c *Client) readToken() string {
	return cmp.Or(c.Token, os.Getenv("GITLAB_TOKEN"))
}

func (c *Client) httpClient() *http.Client {
	hc := *cmp.Or(c.HTTP, &http.Client{Timeout: timeout})
	hc.Transport = c.requests.Transport(c.log, cmp.Or(hc.Transport, http.DefaultTransport))
	return &hc
}
