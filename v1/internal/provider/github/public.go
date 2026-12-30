package github

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	ghapi "github.com/cli/go-gh/v2/pkg/api"
)

const (
	publicHost   = "github.com"
	maxRefsBytes = 64 << 20
)

type Public struct {
	client *http.Client
}

func (c *Client) public() *Public {
	if c.host != publicHost {
		return nil
	}
	return &Public{client: &http.Client{Transport: c.requests.Transport(c.log, cmp.Or(c.Transport, http.DefaultTransport)), Timeout: timeout}}
}

func (p *Public) Refs(ctx context.Context, owner, repo string) (refs map[string]string, err error) {
	body, err := p.get(ctx, fmt.Sprintf("https://%s/%s/%s/info/refs?service=git-upload-pack", publicHost, url.PathEscape(owner), url.PathEscape(repo)))
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, body.Close()) }()
	return parseRefs(io.LimitReader(body, maxRefsBytes))
}

func (p *Public) File(ctx context.Context, owner, repo, commit, file string) (io.ReadCloser, error) {
	return p.get(ctx, fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s/%s", url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(commit), EscapePath(file)))
}

func (p *Public) REST(ctx context.Context, path string, answer any) (err error) {
	body, err := p.get(ctx, "https://api."+publicHost+"/"+path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, body.Close()) }()
	return json.UnmarshalRead(body, answer)
}

func (p *Public) get(ctx context.Context, address string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, http.NoBody)
	if err != nil {
		return nil, err
	}
	res, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	switch res.StatusCode {
	case http.StatusOK:
		return res.Body, nil
	case http.StatusNotFound, http.StatusUnauthorized:
		return nil, errors.Join(fs.ErrNotExist, res.Body.Close())
	}
	return nil, errors.Join(ghapi.HandleHTTPError(res), res.Body.Close())
}

func EscapePath(file string) string {
	return (&url.URL{Path: file}).EscapedPath()
}

func parseRefs(r io.Reader) (map[string]string, error) {
	refs := map[string]string{}
	for {
		line, err := packet(r)
		if errors.Is(err, io.EOF) {
			return refs, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read the refs: %w", err)
		}
		line, _, _ = strings.Cut(strings.TrimSuffix(line, "\n"), "\x00")
		if commit, name, ok := strings.Cut(line, " "); ok && commit != "#" {
			refs[name] = commit
		}
	}
}

func packet(r io.Reader) (string, error) {
	const header = 4
	size := make([]byte, header)
	if _, err := io.ReadFull(r, size); err != nil {
		return "", err
	}
	n, err := strconv.ParseUint(string(size), 16, 16)
	if err != nil || n > 0 && n < header {
		return "", fmt.Errorf("%q isn't the size of a packet", size)
	}
	if n == 0 {
		return "", nil
	}
	line := make([]byte, n-header)
	if _, err := io.ReadFull(r, line); err != nil {
		return "", io.ErrUnexpectedEOF
	}
	return string(line), nil
}
