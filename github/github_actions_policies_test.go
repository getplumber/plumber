package github

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cli/go-gh/v2/pkg/api"
)

// swapPoliciesRESTClient replaces the header-carrying client seam with
// one that lands on the test server and keeps the headers the
// production code asks for, so a handler can assert on them.
func swapPoliciesRESTClient(t *testing.T, server *httptest.Server) {
	t.Helper()
	orig := newGitHubRESTClientWithHeaders
	newGitHubRESTClientWithHeaders = func(host string, headers map[string]string) (*api.RESTClient, error) {
		base, err := url.Parse(server.URL)
		if err != nil {
			t.Fatalf("parse server URL: %v", err)
		}
		return api.NewRESTClient(api.ClientOptions{
			Host:      "api.github.com",
			AuthToken: "test-token",
			Headers:   headers,
			Transport: &rewriteTransport{base: base},
		})
	}
	t.Cleanup(func() { newGitHubRESTClientWithHeaders = orig })
}

// eventPolicy is the full shape GET .../actions/policies/{id} returns.
func eventPolicy(id int, name string, events []string) map[string]any {
	return map[string]any{
		"id": id, "name": name, "target": "actions",
		"source_type": "Repository", "source": "owner/repo",
		"enforcement": "active",
		"conditions": map[string]any{"workflow_path": map[string]any{
			"include": []string{".github/workflows/a.yml"},
			"exclude": []string{".github/workflows/b.yml"},
		}},
		"rules": []map[string]any{{
			"type":       "restrict_action_events",
			"parameters": map[string]any{"allowed_events": events},
		}},
		"_links": map[string]any{"self": map[string]any{
			"href": fmt.Sprintf("https://api.github.com/repos/owner/repo/actions/policies/%d", id),
		}},
	}
}

// listed is the slim shape the listing returns: the real endpoint leaves
// out conditions and rules (seen on 2026-12-02).
func listed(full map[string]any) map[string]any {
	slim := map[string]any{}
	for k, v := range full {
		if k != "conditions" && k != "rules" {
			slim[k] = v
		}
	}
	return slim
}

// servePolicies serves the listing through list, and each policy's
// details from details, keyed by the request path.
func servePolicies(t *testing.T, list http.HandlerFunc, details map[string]map[string]any) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/owner/repo/actions/policies", list)
	detail := func(w http.ResponseWriter, r *http.Request) {
		d, ok := details[r.URL.Path]
		if !ok {
			http.Error(w, "Not Found", http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(d)
	}
	mux.HandleFunc("/repos/owner/repo/actions/policies/", detail)
	mux.HandleFunc("/orgs/", detail)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	swapPoliciesRESTClient(t, server)
}

func detailsOf(policies ...map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, p := range policies {
		href := p["_links"].(map[string]any)["self"].(map[string]any)["href"].(string)
		out[strings.TrimPrefix(href, "https://api.github.com")] = p
	}
	return out
}

func listOf(policies ...map[string]any) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		slim := make([]map[string]any, 0, len(policies))
		for _, p := range policies {
			slim = append(slim, listed(p))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"total_count": len(slim), "policies": slim})
	}
}

func TestFetchGitHubActionsPolicies_MapsEventRuleFromDetails(t *testing.T) {
	p := eventPolicy(1, "Limit events", []string{"push", "pull_request"})
	servePolicies(t, listOf(p), detailsOf(p))

	got, known, err := FetchGitHubActionsPolicies("", "owner", "repo")
	if err != nil || !known {
		t.Fatalf("unexpected result: known=%v err=%v", known, err)
	}
	if len(got) != 1 {
		t.Fatalf("expected one policy, got %+v", got)
	}
	g := got[0]
	if g.Name != "Limit events" || g.SourceType != "Repository" || g.Enforcement != "active" || !g.HasEventRule {
		t.Fatalf("policy: %+v", g)
	}
	if want := []string{"push", "pull_request"}; !reflect.DeepEqual(g.AllowedEvents, want) {
		t.Fatalf("AllowedEvents = %v, want %v", g.AllowedEvents, want)
	}
	if want := []string{".github/workflows/a.yml"}; !reflect.DeepEqual(g.IncludePaths, want) {
		t.Fatalf("IncludePaths = %v, want %v", g.IncludePaths, want)
	}
	if want := []string{".github/workflows/b.yml"}; !reflect.DeepEqual(g.ExcludePaths, want) {
		t.Fatalf("ExcludePaths = %v, want %v", g.ExcludePaths, want)
	}
}

func TestFetchGitHubActionsPolicies_SendsAPIVersion(t *testing.T) {
	var listCalls, detailCalls atomic.Int32
	check := func(r *http.Request) {
		if got := r.Header.Get("X-GitHub-Api-Version"); got != "2026-03-10" {
			t.Errorf("%s: X-GitHub-Api-Version = %q, want 2026-03-10", r.URL.Path, got)
		}
	}
	p := eventPolicy(1, "p", []string{"push"})
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/owner/repo/actions/policies", func(w http.ResponseWriter, r *http.Request) {
		listCalls.Add(1)
		check(r)
		if got := r.URL.Query().Get("per_page"); got != "100" {
			t.Errorf("per_page = %q, want 100", got)
		}
		if got := r.URL.Query().Get("has_parents"); got != "true" {
			t.Errorf("has_parents = %q, want true", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"policies": []map[string]any{listed(p)}})
	})
	mux.HandleFunc("/repos/owner/repo/actions/policies/1", func(w http.ResponseWriter, r *http.Request) {
		detailCalls.Add(1)
		check(r)
		_ = json.NewEncoder(w).Encode(p)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	swapPoliciesRESTClient(t, server)

	if _, known, err := FetchGitHubActionsPolicies("", "owner", "repo"); err != nil || !known {
		t.Fatalf("unexpected result: known=%v err=%v", known, err)
	}
	if listCalls.Load() != 1 || detailCalls.Load() != 1 {
		t.Fatalf("calls: list=%d detail=%d, want 1 and 1", listCalls.Load(), detailCalls.Load())
	}
}

func TestFetchGitHubActionsPolicies_Paginates(t *testing.T) {
	one, two := eventPolicy(1, "one", []string{"push"}), eventPolicy(2, "two", []string{"push"})
	servePolicies(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "2" {
			_ = json.NewEncoder(w).Encode(map[string]any{"policies": []map[string]any{listed(two)}})
			return
		}
		w.Header().Set("Link", `<https://api.github.com/repos/owner/repo/actions/policies?per_page=100&page=2>; rel="next"`)
		_ = json.NewEncoder(w).Encode(map[string]any{"policies": []map[string]any{listed(one)}})
	}, detailsOf(one, two))

	got, known, err := FetchGitHubActionsPolicies("", "owner", "repo")
	if err != nil || !known {
		t.Fatalf("unexpected result: known=%v err=%v", known, err)
	}
	if len(got) != 2 || got[0].Name != "one" || got[1].Name != "two" {
		t.Fatalf("expected both pages, got %+v", got)
	}
}

// An organization policy's self link points at the organization endpoint;
// the details are read there.
func TestFetchGitHubActionsPolicies_ReadsOrgPolicyThroughSelfLink(t *testing.T) {
	org := eventPolicy(7, "org", []string{"push"})
	org["source_type"] = "Organization"
	org["_links"] = map[string]any{"self": map[string]any{"href": "https://api.github.com/orgs/acme/actions/policies/7"}}
	servePolicies(t, listOf(org), detailsOf(org))

	got, known, err := FetchGitHubActionsPolicies("", "owner", "repo")
	if err != nil || !known || len(got) != 1 || !got[0].HasEventRule || got[0].SourceType != "Organization" {
		t.Fatalf("unexpected result: %+v %v %v", got, known, err)
	}
}

// One policy whose details are refused makes the whole answer unknown:
// Plumber can't tell which files it covers.
func TestFetchGitHubActionsPolicies_RefusedDetailIsUnknown(t *testing.T) {
	readable, hidden := eventPolicy(1, "readable", []string{"push"}), eventPolicy(2, "hidden", []string{"push"})
	servePolicies(t, listOf(readable, hidden), detailsOf(readable))

	got, known, err := FetchGitHubActionsPolicies("", "owner", "repo")
	if err != nil || known || got != nil {
		t.Fatalf("expected nil,false,nil, got %+v %v %v", got, known, err)
	}
}

func TestFetchGitHubActionsPolicies_NotFoundIsUnknown(t *testing.T) {
	servePolicies(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "Not Found", http.StatusNotFound)
	}, nil)
	got, known, err := FetchGitHubActionsPolicies("", "owner", "repo")
	if err != nil || known || got != nil {
		t.Fatalf("expected nil,false,nil, got %+v %v %v", got, known, err)
	}
}

func TestFetchGitHubActionsPolicies_ForbiddenIsUnknown(t *testing.T) {
	servePolicies(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "Forbidden", http.StatusForbidden)
	}, nil)
	got, known, err := FetchGitHubActionsPolicies("", "owner", "repo")
	if err != nil || known || got != nil {
		t.Fatalf("expected nil,false,nil, got %+v %v %v", got, known, err)
	}
}

func TestFetchGitHubActionsPolicies_ServerErrorReturnsError(t *testing.T) {
	servePolicies(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}, nil)
	got, known, err := FetchGitHubActionsPolicies("", "owner", "repo")
	if err == nil || known || got != nil {
		t.Fatalf("expected nil,false,error, got %+v %v %v", got, known, err)
	}
}

func TestFetchGitHubActionsPolicies_ActorOnlyPolicy(t *testing.T) {
	actors := map[string]any{
		"id": 3, "name": "actors", "source_type": "Organization", "enforcement": "active",
		"conditions": map[string]any{},
		"rules": []map[string]any{{
			"type":       "restrict_actions_actors",
			"parameters": map[string]any{"allowed_actors": []map[string]any{{"id": 1, "type": "Team"}}},
		}},
		"_links": map[string]any{"self": map[string]any{"href": "https://api.github.com/orgs/acme/actions/policies/3"}},
	}
	servePolicies(t, listOf(actors), detailsOf(actors))
	got, known, err := FetchGitHubActionsPolicies("", "owner", "repo")
	if err != nil || !known || len(got) != 1 {
		t.Fatalf("unexpected result: %+v %v %v", got, known, err)
	}
	if got[0].HasEventRule || len(got[0].AllowedEvents) != 0 {
		t.Fatalf("an actor-only policy must carry no event rule, got %+v", got[0])
	}
}

// A failure that never reaches an HTTP response (DNS, connection refused,
// timeout) degrades like a 403 or 404: known=false, no error.
func TestFetchGitHubActionsPolicies_NetworkFailureIsUnknown(t *testing.T) {
	orig := newGitHubRESTClientWithHeaders
	newGitHubRESTClientWithHeaders = func(host string, headers map[string]string) (*api.RESTClient, error) {
		return api.NewRESTClient(api.ClientOptions{AuthToken: "test-token", Headers: headers, Transport: failingTransport{}})
	}
	t.Cleanup(func() { newGitHubRESTClientWithHeaders = orig })

	got, known, err := FetchGitHubActionsPolicies("", "owner", "repo")
	if err != nil {
		t.Fatalf("a network failure must never surface as an error, got %v", err)
	}
	if known || got != nil {
		t.Fatalf("expected known=false and no policies, got %+v known=%v", got, known)
	}
}

// A listing that never stops answering a next page is read for
// maxLanePages pages, then the lane answers unknown: the list it holds is
// not the whole one.
func TestFetchGitHubActionsPolicies_StopsAtPageCap(t *testing.T) {
	var calls atomic.Int32
	servePolicies(t, func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) > 100 {
			t.Error("more than 100 pages requested")
			return
		}
		w.Header().Set("Link", `<https://api.github.com/repos/owner/repo/actions/policies?per_page=100&has_parents=true&page=9>; rel="next"`)
		_ = json.NewEncoder(w).Encode(map[string]any{"policies": []map[string]any{listed(eventPolicy(1, "p", []string{"push"}))}})
	}, nil)

	got, known, err := FetchGitHubActionsPolicies("", "owner", "repo")
	if err != nil || known || got != nil {
		t.Fatalf("got (%v, %v, %v), want (nil, false, nil)", got, known, err)
	}
	if n := calls.Load(); n != maxLanePages {
		t.Fatalf("pages = %d, want %d", n, maxLanePages)
	}
}

func TestFetchGitHubActionsPolicies_MissingOwnerOrRepo(t *testing.T) {
	got, known, err := FetchGitHubActionsPolicies("", "", "repo")
	if err != nil || known || got != nil {
		t.Fatalf("expected a quiet no-op, got %+v %v %v", got, known, err)
	}
}

func TestActionsPolicyDetailPath(t *testing.T) {
	withHref := func(id int64, href string) remoteActionsPolicy {
		var p remoteActionsPolicy
		p.ID = id
		p.Links.Self.Href = href
		return p
	}
	tests := []struct {
		name string
		p    remoteActionsPolicy
		want string
	}{
		{"github.com repository", withHref(1, "https://api.github.com/repos/o/r/actions/policies/1"), "repos/o/r/actions/policies/1"},
		{"github.com organization", withHref(2, "https://api.github.com/orgs/acme/actions/policies/2"), "orgs/acme/actions/policies/2"},
		{"enterprise", withHref(3, "https://api.github.com/enterprises/big/actions/policies/3"), "enterprises/big/actions/policies/3"},
		{"GHES", withHref(4, "https://ghes.example/api/v3/repos/o/r/actions/policies/4"), "repos/o/r/actions/policies/4"},
		{"no link", withHref(5, ""), "repos/owner/repo/actions/policies/5"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := actionsPolicyDetailPath(tc.p, "owner", "repo"); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

