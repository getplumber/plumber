package github

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	ghapi "github.com/cli/go-gh/v2/pkg/api"
	"github.com/rs/zerolog"

	"github.com/getplumber/plumber/v1/internal/git"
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

	clone *git.Clone
	root  *os.Root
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

func (c *Client) repoPath() string {
	return fmt.Sprintf("repos/%s/%s", url.PathEscape(c.owner), url.PathEscape(c.repo))
}

func (c *Client) noDefaultCommit() error {
	return fmt.Errorf("%s/%s has no commit on its default branch", c.owner, c.repo)
}

func (c *Client) resolve(ctx context.Context, rest *ghapi.RESTClient) (string, error) {
	var repo struct {
		DefaultBranch string `json:"default_branch"`
	}
	err := rest.DoWithContext(ctx, http.MethodGet, c.repoPath(), nil, &repo)
	switch {
	case status(err) == http.StatusNotFound:
		return "", fmt.Errorf("repository %s/%s not found, or the token can't read it", c.owner, c.repo)
	case err != nil:
		return "", fmt.Errorf("read %s/%s: %w", c.owner, c.repo, err)
	case c.ref == "" && repo.DefaultBranch == "":
		return "", c.noDefaultCommit()
	}
	var commit struct {
		SHA string `json:"sha"`
	}
	ref := (&url.URL{Path: cmp.Or(c.ref, repo.DefaultBranch)}).EscapedPath()
	err = rest.DoWithContext(ctx, http.MethodGet, c.repoPath()+"/commits/"+ref, nil, &commit)
	if err == nil {
		return commit.SHA, nil
	}
	switch status(err) {
	case http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity:
		if c.ref == "" {
			return "", c.noDefaultCommit()
		}
		return "", fmt.Errorf("%s/%s has no ref %s", c.owner, c.repo, c.ref)
	}
	return "", fmt.Errorf("read %s/%s: %w", c.owner, c.repo, err)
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

func (c *Client) cloneURL() string {
	return cmp.Or(c.CloneURL, "https://"+c.host+"/"+c.owner+"/"+c.repo+".git")
}

func (c *Client) Files(ctx context.Context, paths []string) (fs.FS, error) {
	tok, err := c.token()
	if err != nil {
		return nil, err
	}
	rest, err := ghapi.NewRESTClient(c.options(tok))
	if err != nil {
		return nil, err
	}
	sha, err := c.resolve(ctx, rest)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	c.clone, err = git.SparseClone(ctx, c.cloneURL(), sha, git.Auth{User: "x-access-token", Token: tok}, paths)
	if err != nil {
		return nil, fmt.Errorf("read %s/%s: %w", c.owner, c.repo, err)
	}
	c.log.Debug().Str("target", c.String()).Str("commit", sha).Dur("took", time.Since(start)).Msg("cloned")
	c.root, err = os.OpenRoot(c.clone.Dir())
	if err != nil {
		return nil, fmt.Errorf("read %s/%s: %w", c.owner, c.repo, err)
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

func (c *Client) options(tok string) ghapi.ClientOptions {
	return ghapi.ClientOptions{
		Host:         c.host,
		AuthToken:    tok,
		Transport:    authTransport{host: c.host, token: tok, rt: cmp.Or(c.Transport, http.DefaultTransport)},
		Timeout:      timeout,
		LogIgnoreEnv: true,
	}
}

type authTransport struct {
	host, token string
	rt          http.RoundTripper
}

func (a authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get("Authorization") == "" && strings.EqualFold(req.URL.Host, a.host) {
		req = req.Clone(req.Context())
		req.Header.Set("Authorization", "token "+a.token)
	}
	return a.rt.RoundTrip(req)
}

func (c *Client) token() (string, error) {
	if tok := cmp.Or(c.Token, os.Getenv("GITHUB_TOKEN"), os.Getenv("GH_TOKEN")); tok != "" {
		return tok, nil
	}
	return "", errors.New("GitHub needs a token: export GITHUB_TOKEN or GH_TOKEN")
}
