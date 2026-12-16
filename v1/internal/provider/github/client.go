package github

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	ghapi "github.com/cli/go-gh/v2/pkg/api"
	"github.com/rs/zerolog"

	"github.com/getplumber/plumber/v1/internal/provider/clone"
	"github.com/getplumber/plumber/v1/internal/provider/snapshot"
)

const timeout = 60 * time.Second

type Client struct {
	log         zerolog.Logger
	host        string
	owner, repo string
	ref         string
	clone       *clone.Repo

	Token     string
	Transport http.RoundTripper
}

func NewClient(log zerolog.Logger, host, owner, repo, ref string) *Client {
	return &Client{log: log, host: host, owner: owner, repo: repo, ref: ref}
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
		return "", fmt.Errorf("read the workflows of %s/%s: %w", c.owner, c.repo, err)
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
	return "", fmt.Errorf("read the workflows of %s/%s: %w", c.owner, c.repo, err)
}

func status(err error) int {
	if e, ok := errors.AsType[*ghapi.HTTPError](err); ok {
		return e.StatusCode
	}
	return 0
}

const workflowsQuery = `query($owner: String!, $name: String!, $commit: String!, $tree: String!) {
  repository(owner: $owner, name: $name) {
    commit: object(expression: $commit) { ... on Commit { oid } }
    workflows: object(expression: $tree) {
      ... on Tree { entries { name type object { ... on Blob { text isTruncated isBinary } } } }
    }
  }
}`

type workflowsData struct {
	Repository *struct {
		Commit *struct {
			OID string `json:"oid"`
		} `json:"commit"`
		Workflows *struct {
			Entries []treeEntry `json:"entries"`
		} `json:"workflows"`
	} `json:"repository"`
}

type treeEntry struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Object struct {
		Text        *string `json:"text"`
		IsTruncated bool    `json:"isTruncated"`
		IsBinary    bool    `json:"isBinary"`
	} `json:"object"`
}

func (e treeEntry) isWorkflow() bool {
	return e.Type == "blob" && !e.Object.IsBinary && e.Object.Text != nil && isWorkflowFile(e.Name)
}

func (c *Client) Fetch(ctx context.Context) (*snapshot.Snapshot, error) {
	rest, raw, gql, err := c.apiClients()
	if err != nil {
		return nil, err
	}
	sha, err := c.resolve(ctx, rest)
	if err != nil {
		return nil, err
	}
	var data workflowsData
	vars := map[string]any{"owner": c.owner, "name": c.repo, "commit": sha, "tree": sha + ":" + WorkflowsDir}
	if err := gql.DoWithContext(ctx, workflowsQuery, vars, &data); err != nil {
		return nil, fmt.Errorf("read the workflows of %s/%s: %w", c.owner, c.repo, err)
	}
	r := data.Repository
	switch {
	case r == nil:
		return nil, fmt.Errorf("repository %s/%s not found, or the token can't read it", c.owner, c.repo)
	case r.Commit == nil || r.Commit.OID == "":
		return nil, fmt.Errorf("read the workflows of %s/%s: no commit %s", c.owner, c.repo, sha)
	}
	s := &snapshot.Snapshot{Commit: sha, Files: map[string][]byte{}}
	c.log.Debug().Str("target", c.String()).Str("commit", s.Commit).Msg("fetched")
	if r.Workflows == nil {
		return s, nil
	}
	for _, e := range r.Workflows.Entries {
		if !e.isWorkflow() {
			continue
		}
		p := WorkflowsDir + "/" + e.Name
		if !e.Object.IsTruncated {
			s.Files[p] = []byte(*e.Object.Text)
			continue
		}
		data, err := c.raw(ctx, raw, p, s.Commit)
		if err != nil {
			return nil, err
		}
		s.Files[p] = data
	}
	return s, nil
}

func (c *Client) raw(ctx context.Context, rest *ghapi.RESTClient, file, commit string) ([]byte, error) {
	p := fmt.Sprintf("%s/contents/%s?ref=%s", c.repoPath(), (&url.URL{Path: file}).EscapedPath(), url.QueryEscape(commit))
	resp, err := rest.RequestWithContext(ctx, http.MethodGet, p, nil)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", file, err)
	}
	data, err := io.ReadAll(resp.Body)
	if err = errors.Join(err, resp.Body.Close()); err != nil {
		return nil, fmt.Errorf("read %s: %w", file, err)
	}
	return data, nil
}

func (c *Client) apiClients() (rest, raw *ghapi.RESTClient, gql *ghapi.GraphQLClient, err error) {
	opts, err := c.options()
	if err != nil {
		return nil, nil, nil, err
	}
	if rest, err = ghapi.NewRESTClient(opts); err != nil {
		return nil, nil, nil, err
	}
	if gql, err = ghapi.NewGraphQLClient(opts); err != nil {
		return nil, nil, nil, err
	}
	opts.Headers = map[string]string{"Accept": "application/vnd.github.raw+json"}
	if raw, err = ghapi.NewRESTClient(opts); err != nil {
		return nil, nil, nil, err
	}
	return rest, raw, gql, nil
}

func (c *Client) options() (ghapi.ClientOptions, error) {
	tok, err := c.token()
	if err != nil {
		return ghapi.ClientOptions{}, err
	}
	return ghapi.ClientOptions{
		Host:         c.host,
		AuthToken:    tok,
		Transport:    authTransport{host: c.host, token: tok, rt: cmp.Or(c.Transport, http.DefaultTransport)},
		Timeout:      timeout,
		LogIgnoreEnv: true,
	}, nil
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
