// Package github connects to the GitHub API.
package github

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	ghapi "github.com/cli/go-gh/v2/pkg/api"
	"github.com/rs/zerolog"

	"github.com/getplumber/plumber/v1/internal/provider"
)

const timeout = 60 * time.Second

type Client struct {
	log         zerolog.Logger
	host        string
	owner, repo string
	ref         string

	Token     string
	Transport http.RoundTripper
	CloneURL  string

	requests provider.Requests
	mu       sync.Mutex
	sess     *Session
}

type Session struct {
	REST    *ghapi.RESTClient
	GraphQL *ghapi.GraphQLClient
	Raw     *ghapi.RESTClient
	Public  *Public
	Host    string
	Owner   string
	Repo    string
	SHA     string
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
	if tok == "" {
		if c.host != publicHost {
			return nil, fmt.Errorf("%s needs a token: export GITHUB_TOKEN or GH_TOKEN", c.host)
		}
		c.log.Warn().Msg("no token: only public data is read. Export GITHUB_TOKEN or GH_TOKEN to run every check")
	}
	var err error
	s, opts := &Session{Host: c.host, Owner: c.owner, Repo: c.repo, Public: c.public(), token: tok, Anonymous: tok == ""}, c.options(tok)
	if s.REST, err = ghapi.NewRESTClient(opts); err != nil {
		return nil, err
	}
	raw := opts
	raw.Headers = map[string]string{"Accept": "application/vnd.github.raw"}
	if s.Raw, err = ghapi.NewRESTClient(raw); err != nil {
		return nil, err
	}
	if s.GraphQL, err = ghapi.NewGraphQLClient(opts); err != nil {
		return nil, err
	}
	if s.SHA, err = c.resolve(ctx, s); err != nil {
		return nil, err
	}
	c.sess = s
	return s, nil
}

func New(log zerolog.Logger, host, path, ref string) (*Client, error) {
	owner, repo, ok := strings.Cut(path, "/")
	if !ok || owner == "" || repo == "" || strings.Contains(repo, "/") {
		if ok && strings.Contains(owner, ".") {
			return nil, fmt.Errorf("a GitHub target on another host is a URL: write %q", "https://"+path)
		}
		return nil, fmt.Errorf("a GitHub target is owner/repo (got %q on %s)", path, host)
	}
	return &Client{log: log, host: host, owner: owner, repo: repo, ref: ref}, nil
}

func (c *Client) String() string { return c.host + "/" + c.owner + "/" + c.repo }

func (c *Client) repoPath() string { return RepoPath(c.owner, c.repo) }

func (s *Session) RepoPath() string { return RepoPath(s.Owner, s.Repo) }

func RepoPath(owner, repo string) string {
	return fmt.Sprintf("repos/%s/%s", url.PathEscape(owner), url.PathEscape(repo))
}

func (c *Client) noCommit() error {
	if c.ref == "" {
		return fmt.Errorf("%s/%s has no commit on its default branch", c.owner, c.repo)
	}
	return fmt.Errorf("%s/%s has no ref %s: check that it's pushed", c.owner, c.repo, c.ref)
}

func (c *Client) resolve(ctx context.Context, s *Session) (string, error) {
	var commit struct {
		SHA string `json:"sha"`
	}
	err := s.REST.DoWithContext(ctx, http.MethodGet, c.repoPath()+"/commits/"+EscapePath(cmp.Or(c.ref, "HEAD")), nil, &commit)
	if err == nil {
		return commit.SHA, nil
	}
	switch status(err) {
	case http.StatusConflict, http.StatusUnprocessableEntity:
		return "", c.noCommit()
	case http.StatusNotFound:
		return "", c.notFound(ctx, s)
	}
	return "", c.readError(err)
}

func (c *Client) notFound(ctx context.Context, s *Session) error {
	var repo struct{}
	err := s.REST.DoWithContext(ctx, http.MethodGet, c.repoPath(), nil, &repo)
	switch {
	case err == nil:
		return c.noCommit()
	case status(err) == http.StatusNotFound && s.Anonymous:
		return fmt.Errorf("repository %s/%s not found, or it may be private: export GITHUB_TOKEN or GH_TOKEN to read it", c.owner, c.repo)
	case status(err) == http.StatusNotFound:
		return fmt.Errorf("repository %s/%s not found, or the token can't read it", c.owner, c.repo)
	}
	return c.readError(err)
}

func (c *Client) readError(err error) error {
	return fmt.Errorf("read %s/%s: %w", c.owner, c.repo, err)
}

func status(err error) int {
	if e, ok := errors.AsType[*ghapi.HTTPError](err); ok {
		return e.StatusCode
	}
	return 0
}

func (*Client) Name() string {
	return provider.GitHub
}

func (c *Client) options(tok string) ghapi.ClientOptions {
	return ghapi.ClientOptions{
		Host:         c.host,
		AuthToken:    cmp.Or(tok, "none"),
		Transport:    authTransport{host: c.host, token: tok, rt: c.requests.Transport(c.log, cmp.Or(c.Transport, http.DefaultTransport))},
		Timeout:      timeout,
		LogIgnoreEnv: true,
	}
}

type authTransport struct {
	host, token string
	rt          http.RoundTripper
}

func (a authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	switch {
	case a.token == "":
		req = req.Clone(req.Context())
		req.Header.Del("Authorization")
	case req.Header.Get("Authorization") == "" && strings.EqualFold(req.URL.Host, a.host):
		req = req.Clone(req.Context())
		req.Header.Set("Authorization", "token "+a.token)
	}
	return a.rt.RoundTrip(req)
}

func (c *Client) readToken() string {
	return cmp.Or(c.Token, os.Getenv("GITHUB_TOKEN"), os.Getenv("GH_TOKEN"))
}
