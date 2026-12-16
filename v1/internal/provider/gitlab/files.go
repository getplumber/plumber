package gitlab

import (
	"context"
	"fmt"
	"io/fs"
	"os"

	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/v1/internal/provider/clone"
)

func (*Client) Name() string { return "gitlab" }

func (c *Client) Files(ctx context.Context, patterns []string) (fs.FS, error) {
	gl, err := c.gitlabClient()
	if err != nil {
		return nil, err
	}
	sha, err := c.resolve(ctx, gl)
	if err != nil {
		return nil, err
	}
	c.commit = sha
	tok, err := c.token()
	if err != nil {
		return nil, err
	}
	if os.Getenv("PLUMBER_PROTO_READER") == "gogit" {
		return c.filesGoGit(ctx, gl, sha, tok, patterns)
	}
	c.clone, err = clone.Sparse(ctx, c.log, c.URL+"/"+c.path+".git", sha, clone.Basic("oauth2", tok), patterns)
	if err != nil {
		return nil, err
	}
	return os.DirFS(c.clone.Dir), nil
}

func (c *Client) Close() error { return c.clone.Close() }

type MergedCI struct {
	YAML     []byte
	Includes []string
}

func (c *Client) MergedCI(ctx context.Context) (*MergedCI, error) {
	gl, err := c.gitlabClient()
	if err != nil {
		return nil, err
	}
	res, _, err := gl.Validate.ProjectLint(c.path, &gitlab.ProjectLintOptions{ContentRef: new(c.commit)}, gitlab.WithContext(ctx))
	if err != nil {
		return nil, fmt.Errorf("merge the CI configuration of %s: %w", c, err)
	}
	if !res.Valid {
		return nil, fmt.Errorf("the CI configuration of %s is invalid: %v", c, res.Errors)
	}
	m := &MergedCI{YAML: []byte(res.MergedYaml)}
	for _, inc := range res.Includes {
		m.Includes = append(m.Includes, inc.Type+" "+inc.Location)
	}
	return m, nil
}
