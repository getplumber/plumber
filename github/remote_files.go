package github

// Remote repository files (#254): reading the mise files of a repository
// that is not checked out lists the tree in one request and reads the
// files in aliased GraphQL batches, so it costs a few requests whatever
// the number of files.
//
// The listing is REST: GET /repos/:o/:r/git/trees/:rev?recursive=1
// answers every entry in one request. GraphQL has no recursive tree, and
// nesting Tree.entries a few levels a query was measured far slower: on
// jdx/mise (6,664 entries, 533 directories) it took 135 queries and about
// 234 s, some of them timing out, where the REST tree took one request
// and 0.67 s (checked 2026-12-02). GitHub truncates that answer past
// 100,000 entries or 7 MB; a truncated tree is repofs.ErrTooLarge, since a
// mise file left out of it would go unchecked: the caller reports the
// control not evaluated.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/cli/go-gh/v2/pkg/api"

	"github.com/getplumber/plumber/internal/repofs"
)

const (
	// readAliases bounds the files one content query reads.
	readAliases = 50
	// maxBlobBytes is the largest file whose text is used; a larger file
	// is reported with its size and no content (the mise scan reads 2 MiB
	// at most).
	maxBlobBytes = 2 << 20
)

// RemoteFiles reads a GitHub repository at one commit as a
// repofs.Source.
type RemoteFiles struct {
	gql         *api.GraphQLClient
	rest        *api.RESTClient
	owner, repo string
	rev         string
}

// NewRemoteFiles reads owner/repo on host at rev (a commit oid or a ref
// expression, ir.NormalizedPipeline.RemoteRev).
func NewRemoteFiles(host, owner, repo, rev string) (*RemoteFiles, error) {
	if rev == "" {
		rev = "HEAD"
	}
	gql, err := newScannedRepoGraphQL(host)
	if err != nil {
		return nil, err
	}
	rest, err := newGitHubRESTClient(host)
	if err != nil {
		return nil, err
	}
	return &RemoteFiles{gql: gql, rest: rest, owner: owner, repo: repo, rev: rev}, nil
}

// treeRef is rev as the trees endpoint takes it: a commit oid or HEAD as
// is, a refs/heads/ or refs/tags/ expression as its short name.
func treeRef(rev string) string {
	for _, p := range []string{"refs/heads/", "refs/tags/"} {
		if short, ok := strings.CutPrefix(rev, p); ok {
			return short
		}
	}
	return rev
}

// gitTree is the answer of the trees endpoint.
type gitTree struct {
	Tree []struct {
		Path string `json:"path"`
		Mode string `json:"mode"`
	} `json:"tree"`
	Truncated bool `json:"truncated"`
}

// List implements repofs.Source: the whole repository in one request.
func (r *RemoteFiles) List(ctx context.Context) ([]repofs.Entry, error) {
	endpoint := fmt.Sprintf("repos/%s/%s/git/trees/%s?recursive=1",
		url.PathEscape(r.owner), url.PathEscape(r.repo), url.PathEscape(treeRef(r.rev)))
	var t gitTree
	if err := r.rest.DoWithContext(ctx, http.MethodGet, endpoint, nil, &t); err != nil {
		// An empty repository has no tree: GitHub answers 409 "Git
		// Repository is empty". It holds no mise file.
		if httpErr, ok := errors.AsType[*api.HTTPError](err); ok && httpErr.StatusCode == http.StatusConflict {
			return nil, nil
		}
		return nil, fmt.Errorf("list the tree of %s/%s at %s: %w", r.owner, r.repo, r.rev, err)
	}
	if t.Truncated {
		return nil, fmt.Errorf("%w: GitHub cannot list the tree of %s/%s in full (over 100,000 entries or 7 MB); run plumber on a checkout of the repository", repofs.ErrTooLarge, r.owner, r.repo)
	}
	var entries []repofs.Entry
	for _, e := range t.Tree {
		mode, err := strconv.ParseUint(e.Mode, 8, 32)
		if err != nil {
			continue
		}
		if m, ok := repofs.GitMode(uint32(mode)); ok {
			entries = append(entries, repofs.Entry{Path: e.Path, Mode: m})
		}
	}
	return entries, nil
}

// readFields read a file's text, its oid to check the text against, and
// its size.
const readFields = "... on Blob { oid text isTruncated isBinary byteSize }"

type readAnswer struct {
	blobAnswer
	ByteSize int64 `json:"byteSize"`
}

// Read implements repofs.Source. A file GitHub does not give exactly
// (truncated, or text that does not hash to its oid) is read over the
// contents API; a binary file, or one over 2 MiB, comes back with its
// size and an error or no content, and the caller reports it unreadable.
func (r *RemoteFiles) Read(ctx context.Context, paths []string) (map[string]repofs.Blob, error) {
	out := map[string]repofs.Blob{}
	for start := 0; start < len(paths); start += readAliases {
		chunk := paths[start:min(start+readAliases, len(paths))]
		items := make([]treeQueryItem, len(chunk))
		for i, p := range chunk {
			items[i] = treeQueryItem{"f" + strconv.Itoa(i), r.rev + ":" + p, readFields}
		}
		fields, failed, err := queryObjects(r.gql, "remote files: contents", r.owner, r.repo, items)
		if err != nil {
			return nil, fmt.Errorf("read files: %w", err)
		}
		for i, p := range chunk {
			alias := "f" + strconv.Itoa(i)
			if ferr := failed[alias]; ferr != nil {
				out[p] = repofs.Blob{Err: ferr}
				continue
			}
			var b readAnswer
			if isNull(fields[alias]) || json.Unmarshal(fields[alias], &b) != nil {
				continue // nothing there: the caller reports it
			}
			out[p] = r.blob(ctx, p, &b)
		}
	}
	return out, nil
}

func (r *RemoteFiles) blob(ctx context.Context, p string, b *readAnswer) repofs.Blob {
	switch {
	case b.IsBinary:
		return repofs.Blob{Size: b.ByteSize, Err: errors.New("binary file")}
	case b.ByteSize > maxBlobBytes:
		return repofs.Blob{Size: b.ByteSize}
	}
	if text, ok := b.usable(); ok {
		return repofs.Blob{Data: []byte(text), Size: b.ByteSize}
	}
	data, err := fetchFileContentContext(ctx, r.rest, r.owner, r.repo, p, r.rev)
	if err != nil {
		return repofs.Blob{Err: err}
	}
	return repofs.Blob{Data: data, Size: int64(len(data))}
}
