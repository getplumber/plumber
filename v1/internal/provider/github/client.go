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

// Host is github.com, whose API go-gh reaches at api.github.com.
const Host = "github.com"

// timeout is how long a request may take, connection and body included, so
// a provider that stalls ends the run with an error.
const timeout = 60 * time.Second

// Client reads one repository through the GitHub API, with go-gh's clients.
type Client struct {
	log         zerolog.Logger // gets the fetched commit (debug)
	owner, repo string
	branch      string // empty for the default branch

	// Token authenticates the requests; empty means the one of the
	// environment (see token).
	Token string
	// Transport sends the requests; nil means http.DefaultTransport. The
	// unit tests send them to a test server.
	Transport http.RoundTripper
}

// NewClient returns the client of github.com/<owner>/<repo> at branch, or at
// the default branch when branch is empty, which logs to log. Fetch reads
// the token from the environment.
func NewClient(log zerolog.Logger, owner, repo, branch string) *Client {
	return &Client{log: log, owner: owner, repo: repo, branch: branch}
}

func (c *Client) String() string { return Host + "/" + c.owner + "/" + c.repo }

// workflowsQuery reads the commit of a ref and every file of its
// .github/workflows, with their text, in one request. GitHub truncates the
// text of a large blob; Fetch reads those through REST.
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

// treeEntry is one entry of .github/workflows in the workflows query.
type treeEntry struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Object struct {
		Text        *string `json:"text"`
		IsTruncated bool    `json:"isTruncated"`
		IsBinary    bool    `json:"isBinary"`
	} `json:"object"`
}

// isWorkflow reports whether e is a workflow file: a text blob whose name
// ends in .yml or .yaml. Fetch skips the others, so a large file that is
// not a workflow costs no REST request.
func (e treeEntry) isWorkflow() bool {
	ext := path.Ext(e.Name)
	return e.Type == "blob" && !e.Object.IsBinary && e.Object.Text != nil && (ext == ".yml" || ext == ".yaml")
}

// Fetch returns the workflow files of the client's repository at its branch,
// or at the default branch when the branch is empty.
func (c *Client) Fetch(ctx context.Context) (*snapshot.Snapshot, error) {
	// A bare name resolves like `git rev-parse`, where a tag of the same
	// name wins over the branch, so the branch is named in full.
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
		return s, nil // no .github/workflows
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

// raw reads one file at commit through REST, for a blob GraphQL truncated.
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

// apiClients returns the GraphQL client of the workflows query and the REST
// client of the raw files. They always get the token: go-gh would otherwise
// look one up in gh's config, and plumber reads it from the environment only.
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
		LogIgnoreEnv: true, // GH_DEBUG doesn't print the requests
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

// token returns the client's Token, or else the token of GITHUB_TOKEN, or else GH_TOKEN.
func (c *Client) token() (string, error) {
	if tok := cmp.Or(c.Token, os.Getenv("GITHUB_TOKEN"), os.Getenv("GH_TOKEN")); tok != "" {
		return tok, nil
	}
	return "", errors.New("GitHub needs a token: export GITHUB_TOKEN or GH_TOKEN")
}
