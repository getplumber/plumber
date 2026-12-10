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
	"path"
	"time"

	ghapi "github.com/cli/go-gh/v2/pkg/api"
	"github.com/rs/zerolog"

	"github.com/getplumber/plumber/v1/internal/provider/snapshot"
)

const Host = "github.com"

const timeout = 60 * time.Second

type Client struct {
	log         zerolog.Logger
	owner, repo string
	branch      string

	Token     string
	Transport http.RoundTripper
}

func NewClient(log zerolog.Logger, owner, repo, branch string) *Client {
	return &Client{log: log, owner: owner, repo: repo, branch: branch}
}

func (c *Client) String() string { return Host + "/" + c.owner + "/" + c.repo }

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
	ext := path.Ext(e.Name)
	return e.Type == "blob" && !e.Object.IsBinary && e.Object.Text != nil && (ext == ".yml" || ext == ".yaml")
}

func (c *Client) Fetch(ctx context.Context) (*snapshot.Snapshot, error) {
	ref := "HEAD"
	if c.branch != "" {
		ref = "refs/heads/" + c.branch
	}
	gql, rest, err := c.apiClients()
	if err != nil {
		return nil, err
	}
	var data workflowsData
	vars := map[string]any{"owner": c.owner, "name": c.repo, "commit": ref, "tree": ref + ":" + WorkflowsDir}
	if err := gql.DoWithContext(ctx, workflowsQuery, vars, &data); err != nil {
		return nil, fmt.Errorf("read the workflows of %s/%s: %w", c.owner, c.repo, err)
	}
	r := data.Repository
	switch {
	case r == nil:
		return nil, fmt.Errorf("repository %s/%s not found, or the token can't read it", c.owner, c.repo)
	case r.Commit == nil || r.Commit.OID == "":
		if c.branch == "" {
			return nil, fmt.Errorf("%s/%s has no commit on its default branch", c.owner, c.repo)
		}
		return nil, fmt.Errorf("%s/%s has no branch %s", c.owner, c.repo, c.branch)
	}
	s := &snapshot.Snapshot{Commit: r.Commit.OID, Files: map[string][]byte{}}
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
		raw, err := c.raw(ctx, rest, p, s.Commit)
		if err != nil {
			return nil, err
		}
		s.Files[p] = raw
	}
	return s, nil
}

func (c *Client) raw(ctx context.Context, rest *ghapi.RESTClient, file, commit string) ([]byte, error) {
	p := fmt.Sprintf("repos/%s/%s/contents/%s?ref=%s", url.PathEscape(c.owner), url.PathEscape(c.repo),
		(&url.URL{Path: file}).EscapedPath(), url.QueryEscape(commit))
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

func (c *Client) apiClients() (*ghapi.GraphQLClient, *ghapi.RESTClient, error) {
	tok, err := c.token()
	if err != nil {
		return nil, nil, err
	}
	opts := ghapi.ClientOptions{
		Host:         Host,
		AuthToken:    tok,
		Transport:    c.Transport,
		Timeout:      timeout,
		LogIgnoreEnv: true,
	}
	gql, err := ghapi.NewGraphQLClient(opts)
	if err != nil {
		return nil, nil, err
	}
	opts.Headers = map[string]string{"Accept": "application/vnd.github.raw+json"}
	rest, err := ghapi.NewRESTClient(opts)
	if err != nil {
		return nil, nil, err
	}
	return gql, rest, nil
}

func (c *Client) token() (string, error) {
	if tok := cmp.Or(c.Token, os.Getenv("GITHUB_TOKEN"), os.Getenv("GH_TOKEN")); tok != "" {
		return tok, nil
	}
	return "", errors.New("GitHub needs a token: export GITHUB_TOKEN or GH_TOKEN")
}
