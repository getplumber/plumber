package github

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/cli/go-gh/v2/pkg/api"

	"github.com/getplumber/plumber/internal/httpcount"
	"github.com/getplumber/plumber/internal/ir"
)

// ScanGitHubWorkflowsRemote fetches `.github/workflows/*.{yml,yaml}`
// from a GitHub project in one GraphQL tree query (remote_tree.go), the
// Contents API reading only a file the query did not give in full, and
// runs them through the same parser as the local scanner. Used by `plumber analyze
// --project owner/repo` (with optional --github-url for GHES) when
// the user is not inside a local checkout.
//
// host empty → api.github.com. ref empty → repo's default branch.
// Auth resolves via the same go-gh chain the metadata client uses
// (GH_TOKEN / GH_ENTERPRISE_TOKEN / GITHUB_TOKEN / gh auth login).
//
// Repo-side artefacts that need a local checkout (Dockerfiles,
// dependabot.yml, SECURITY.md, Renovate config) are NOT collected in
// remote mode — controls that depend on them simply see absent
// inputs and produce no findings. Same degraded-mode contract as
// missing API auth elsewhere.
func ScanGitHubWorkflowsRemote(host, owner, repo, ref string, enrichActionMetadata, scanMutableExec bool, progressFn ProgressFunc) (*ir.NormalizedPipeline, []error, error) {
	if owner == "" || repo == "" {
		return nil, nil, fmt.Errorf("owner and repo are required for remote scan")
	}

	pipeline := &ir.NormalizedPipeline{
		Provider:      ir.ProviderGitHub,
		ProjectPath:   owner + "/" + repo,
		DefaultBranch: ref,
	}

	// Producer-side check: if the scanned repo is itself an action whose
	// own source fetches mutable remote code, flag it (fetched over raw).
	// Gated on the control being active so a disabled control performs no
	// network fetch of the repo's own action source.
	if scanMutableExec && host == "" {
		pipeline.SelfActionMutableExec = ScanRemoteSelfAction(owner, repo, ref)
	}

	rest, err := newGitHubRESTClient(host)
	if err != nil {
		// ErrAuthRequired carries an actionable multi-line message;
		// wrapping it with "github api client:" turns it into a stack
		// frame in the user-facing output. Pass it through verbatim.
		if errors.Is(err, ErrAuthRequired) {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("github api client: %w", err)
	}

	gql, err := newScannedRepoGraphQL(host)
	if err != nil {
		if errors.Is(err, ErrAuthRequired) {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("github graphql client: %w", err)
	}
	tree, err := loadWorkflowTree(gql, owner, repo, ref)
	if err != nil {
		return nil, nil, fmt.Errorf("list workflows: %w", err)
	}
	listing := tree.files
	pipeline.RemoteRev = tree.rev
	if tree.commit != "" {
		pipeline.RemoteRev = tree.commit
	}

	// Record the file count on the pipeline so the caller can use
	// TotalProgressStepsForPipeline for the post-scan slots without
	// having to thread `len(listing)` through extra return values.
	pipeline.WorkflowFileCount = len(listing)

	// Progress bar layout (slots 1..(4+N+M), see
	// TotalProgressStepsForPipeline for the full breakdown):
	//   1                slot for the listing call itself
	//   2..(1+N)         one slot per workflow file fetched here
	//   (2+N)..(1+N+M)   one slot per unique action ref (enrichment
	//                    phase below; M known only after parsing)
	//   (2+N+M)..(4+N+M) caller's trailing slots (branch protection
	//                    resolve, policy eval, analysis complete)
	//
	// During the listing + fetch phase M is unknown, so we report
	// against a partial total (1+N) to keep the bar's percentage
	// monotonic for the visible phase. After parsing we switch to
	// the full total via wrapProgress.
	listingTotal := 1 + len(listing)
	if progressFn != nil {
		progressFn(1, listingTotal, "Listing workflow files")
	}

	var partialErrors []error
	for i, item := range listing {
		baseName := workflowBaseName(item.Name)
		if progressFn != nil {
			progressFn(2+i, listingTotal, "Fetching "+item.Path)
		}
		// The tree query gave the file; one it did not give in full
		// (truncated, binary) reads over the contents API.
		raw, fetchErr := treeEntryText(rest, owner, repo, ref, item)
		if fetchErr != nil {
			partialErrors = append(partialErrors, fmt.Errorf("%s: %w", item.Name, fetchErr))
			continue
		}
		// Retain the file for the JSON report's analyzed-CI-config block (#443).
		pipeline.AnalyzedWorkflows = append(pipeline.AnalyzedWorkflows, ir.AnalyzedWorkflow{Path: item.Path, Content: string(raw)})
		jobs, parseErr := parseGitHubWorkflowJobs(raw, baseName, item.Path)
		if parseErr != nil {
			// GitHub refuses to run a file it cannot parse; that is a
			// finding of its own (ISSUE-423), not a collection failure
			// (#517).
			pipeline.InvalidWorkflows = append(pipeline.InvalidWorkflows, ir.InvalidWorkflow{Path: item.Path, Error: parseErr.Error()})
			continue
		}
		pipeline.Jobs = append(pipeline.Jobs, jobs...)
	}

	sort.Slice(pipeline.Jobs, func(i, j int) bool {
		return pipeline.Jobs[i].Name < pipeline.Jobs[j].Name
	})
	// Sorted explicitly, like the local scanner (github_workflows.go),
	// rather than relying on loadWorkflowTree's own sort as an implicit
	// invariant.
	sort.Slice(pipeline.InvalidWorkflows, func(i, j int) bool {
		return pipeline.InvalidWorkflows[i].Path < pipeline.InvalidWorkflows[j].Path
	})
	var client *GitHubMetadataClient
	if enrichActionMetadata {
		client = NewGitHubMetadataClientForHost(host)
	}
	defs := definitionFetcherForHost(host, client)
	// The resolved pipeline (spec 2026-10-16 section 4.1): the scanned
	// repository's composites are read through the contents API at the
	// scanned ref, the remote ones through the shared definition fetch.
	// The local composites the workflows call come from one more query at
	// the same ref; a composite only another composite calls reads over the
	// contents API.
	var steps []string
	for _, j := range pipeline.Jobs {
		for _, a := range j.Uses {
			steps = append(steps, a.Uses)
		}
	}
	composites := prefetchLocalComposites(gql, owner, repo, tree.rev, localCompositeDirs(steps))
	readLocal := prefetchedReader(composites, contentsReader(rest, owner, repo, ref))
	resolveNestedActions(pipeline, defs, nestedScope{projectPath: pipeline.ProjectPath, readLocal: readLocal})
	linkReusableCallers(pipeline.Jobs, pipeline.ProjectPath)
	if tree.lockfile != nil {
		text, readErr := lockfileText(rest, owner, repo, *tree.lockfile)
		if err := applyWorkflowLockfile(pipeline, githubWorkflowLockfile, text, readErr); err != nil {
			partialErrors = append(partialErrors, err)
		}
	}

	if enrichActionMetadata {
		// Now that parsing is done, we know the unique action count
		// and can switch to the grand total. wrapProgressRemote maps
		// the enrichment's local 1..M counter into global slots
		// (2+N)..(1+N+M).
		enrichActions(pipeline, client, defs, scanMutableExec, wrapProgressRemote(progressFn, pipeline))
	}

	return pipeline, partialErrors, nil
}

// newGitHubRESTClient returns a go-gh REST client bound to host (or
// api.github.com when host is empty).
//
// Auth resolution order (delegated to go-gh): GH_TOKEN → GITHUB_TOKEN
// → `gh auth login` stored credential. When all three are absent we
// surface an actionable error instead of silently degrading to
// anonymous reads — GitHub's anonymous tier is rate-limited to
// 60 req/hour, which on any non-trivial repo produces a partial run
// with rate-limit 403s mid-scan and no clear signal to the user that
// the output is incomplete. The require-auth contract matches the
// GitLab path (which always demands a token) and gives a single
// mental model across providers.
//
// Exposed as a package-level variable so tests can replace it with
// an httptest-backed client (with t.Cleanup() to restore). Production
// code never reassigns it.
var newGitHubRESTClient = func(host string) (*api.RESTClient, error) {
	rest, err := newGoghRESTClient(host)
	if err == nil {
		return rest, nil
	}
	if isAuthTokenMissing(err) {
		return nil, ErrAuthRequired
	}
	return nil, err
}

// newGoghRESTClient sends through httpcount so the run can report what it
// sent. An empty host resolves through the go-gh default chain, exactly as
// api.DefaultRESTClient does.
func newGoghRESTClient(host string) (*api.RESTClient, error) {
	return api.NewRESTClient(api.ClientOptions{Host: host, Transport: httpcount.MemoTransport})
}

// ErrAuthRequired is the actionable error surfaced when go-gh cannot
// resolve any auth credential. The message points the user at the
// three supported sources and the README section that documents
// scopes. Exported so cmd/ and control/ layers can detect the
// sentinel via errors.Is and short-circuit their normal wrap/log
// behaviour — a redundant logrus error log on top of cobra's "Error:"
// prefix on top of "analysis failed:" on top of "github api client:"
// produces a frame stack instead of the actionable message we want.
//
// A GitHub analyze stops with it at startup when no token is available
// (plumber#637): GraphQL has no anonymous access.
var ErrAuthRequired = fmt.Errorf(
	"GitHub analyze needs a token. " +
		"Set up one of:\n" +
		"  export GH_TOKEN=<token>             # personal token (see README §Authenticate for scope guidance)\n" +
		"  export GITHUB_TOKEN=<token>         # auto-set in GitHub Actions runners\n" +
		"  export GH_ENTERPRISE_TOKEN=<token>  # GitHub Enterprise Server\n" +
		"  gh auth login                       # recommended for local dev\n" +
		"To analyze a local clone without the GitHub API (workflow-content controls only), set " +
		EnvDisableGitHubAPI + "=1")

// isAuthTokenMissing matches the error go-gh returns when none of
// GH_TOKEN, GITHUB_TOKEN, or `gh auth login` provides a credential.
// Best-effort string match because go-gh does not export a sentinel.
func isAuthTokenMissing(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "authentication token not found")
}

// remoteContentFile is the single-file fetch shape: content is
// Base64 (RFC 4648, line-wrapped) per the API spec; Encoding is
// always "base64" today but the field is kept so a future API
// change surfaces loudly instead of silently corrupting.
type remoteContentFile struct {
	Content  string `json:"content"`
	Encoding string `json:"encoding"`
}

// treeEntryText is the text of a file the tree query listed: the one the
// query gave or, when it did not give it whole (truncated, binary, not
// byte-faithful), the contents API's.
func treeEntryText(rest *api.RESTClient, owner, repo, ref string, entry treeEntry) ([]byte, error) {
	if text, ok := entry.Object.usable(); ok {
		return []byte(text), nil
	}
	return fetchFileContent(rest, owner, repo, entry.Path, ref)
}

// lockfileText is the text of the workflow lockfile the tree query
// listed. The lockfile lists every workflow of the repository, so it can
// pass the contents API's 1 MiB: a text the query did not give whole is
// read from its git blob, up to maxWorkflowLockfileBytes.
func lockfileText(rest *api.RESTClient, owner, repo string, entry treeEntry) (string, error) {
	b := entry.Object
	if text, ok := b.usable(); ok {
		return text, nil
	}
	if b == nil {
		return "", fmt.Errorf("read %s: GitHub gave no blob", entry.Path)
	}
	if b.ByteSize > maxWorkflowLockfileBytes {
		return "", fmt.Errorf("read %s: file exceeds %d bytes", entry.Path, maxWorkflowLockfileBytes)
	}
	data, err := fetchGitBlob(context.Background(), rest, owner, repo, entry.Path, b.Oid)
	return string(data), err
}

func fetchFileContent(rest *api.RESTClient, owner, repo, filePath, ref string) ([]byte, error) {
	return fetchFileContentContext(context.Background(), rest, owner, repo, filePath, ref)
}

// fetchFileContentContext is fetchFileContent under ctx. Every path segment
// is escaped and the ref is a query value, so a reference read from an
// untrusted container never steers the request path or query.
func fetchFileContentContext(ctx context.Context, rest *api.RESTClient, owner, repo, filePath, ref string) ([]byte, error) {
	endpoint := fmt.Sprintf("repos/%s/%s/contents/%s", url.PathEscape(owner), url.PathEscape(repo), escapePathSegments(filePath))
	if ref != "" {
		endpoint += "?ref=" + url.QueryEscape(ref)
	}
	var f remoteContentFile
	if err := rest.DoWithContext(ctx, http.MethodGet, endpoint, nil, &f); err != nil {
		return nil, err
	}
	if f.Encoding != "" && f.Encoding != "base64" {
		return nil, fmt.Errorf("unexpected content encoding %q for %s", f.Encoding, filePath)
	}
	// GitHub wraps Base64 content at column 60 with newlines per the
	// API docs. encoding/base64 with StdEncoding already accepts the
	// wrapped form when used via DecodeString — but go's standard
	// library is strict about whitespace, so strip newlines first.
	clean := strings.ReplaceAll(f.Content, "\n", "")
	clean = strings.ReplaceAll(clean, " ", "")
	decoded, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("decode base64 for %s: %w", filePath, err)
	}
	return decoded, nil
}

// isNotFound reports whether err is a go-gh HTTPError with status
// 404. The error type lives in cli/go-gh/v2/pkg/api; we type-assert
// to avoid importing the type explicitly at every call site.
func isNotFound(err error) bool {
	if err == nil {
		return false
	}
	type httpError interface {
		Error() string
	}
	// Best-effort match on the message — go-gh's HTTPError.Error()
	// includes "HTTP 404" verbatim.
	_ = httpError(nil)
	return strings.Contains(err.Error(), "HTTP 404") || errors.Is(err, errRepoNotFound)
}
