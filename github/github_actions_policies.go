package github

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/cli/go-gh/v2/pkg/api"

	"github.com/getplumber/plumber/internal/ir"
)

// actionsPoliciesAPIVersion is the REST API version that serves the
// Actions policies endpoint.
const actionsPoliciesAPIVersion = "2026-03-10"

// actionsPoliciesPerPage is the maximum page size of the endpoint.
const actionsPoliciesPerPage = 100

// newGitHubRESTClientWithHeaders builds a REST client that sends the
// given headers on every request; rest.Request cannot set any per call.
// Exposed as a package-level variable so tests can replace it, like
// newGitHubRESTClient.
var newGitHubRESTClientWithHeaders = func(host string, headers map[string]string) (*api.RESTClient, error) {
	rest, err := api.NewRESTClient(api.ClientOptions{Host: host, Headers: headers})
	if err != nil {
		if isAuthTokenMissing(err) {
			return nil, ErrAuthRequired
		}
		return nil, err
	}
	return rest, nil
}

// remoteActionsPoliciesResponse is the slim subset of the Actions
// policies listing we consume.
type remoteActionsPoliciesResponse struct {
	Policies []remoteActionsPolicy `json:"policies"`
}

type remoteActionsPolicy struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	SourceType  string `json:"source_type"`
	Enforcement string `json:"enforcement"`
	Conditions  struct {
		WorkflowPath *struct {
			Include []string `json:"include"`
			Exclude []string `json:"exclude"`
		} `json:"workflow_path"`
	} `json:"conditions"`
	Rules []struct {
		Type       string `json:"type"`
		Parameters struct {
			AllowedEvents []string `json:"allowed_events"`
		} `json:"parameters"`
	} `json:"rules"`
	Links struct {
		Self struct {
			Href string `json:"href"`
		} `json:"self"`
	} `json:"_links"`
}

// FetchGitHubActionsPolicies reads the Actions policies that apply to the
// repository (its own and those inherited from the organization, asked
// for explicitly with has_parents=true), via GET
// /repos/{owner}/{repo}/actions/policies. The listing leaves out each
// policy's conditions and rules (seen on 2026-12-02), so every listed
// policy is then read on its own through its _links.self.href. Same
// contract as FetchGitHubEnvironments: known is false with a nil error on
// 401/403/404 or a network failure, and false with the error on anything
// else, for the caller to log. One unreadable policy makes the whole
// result unknown: Plumber can't tell which files it covers.
func FetchGitHubActionsPolicies(host, owner, repo string) ([]ir.ActionsPolicy, bool, error) {
	if owner == "" || repo == "" {
		return nil, false, nil
	}
	rest, err := newGitHubRESTClientWithHeaders(host, map[string]string{
		"X-GitHub-Api-Version": actionsPoliciesAPIVersion,
	})
	if err != nil {
		return nil, false, err
	}

	var listed []remoteActionsPolicy
	path := fmt.Sprintf("repos/%s/%s/actions/policies?per_page=%d&has_parents=true", owner, repo, actionsPoliciesPerPage)
	for pages := 0; path != ""; pages++ {
		if pages == maxLanePages {
			// Still a next page after the cap: the list is not the whole one.
			return nil, false, nil
		}
		var page remoteActionsPoliciesResponse
		next, known, gerr := getActionsPoliciesJSON(rest, path, &page)
		if !known {
			return nil, false, gerr
		}
		listed = append(listed, page.Policies...)
		path = next
	}

	out := make([]ir.ActionsPolicy, 0, len(listed))
	for _, p := range listed {
		var detail remoteActionsPolicy
		if _, known, gerr := getActionsPoliciesJSON(rest, actionsPolicyDetailPath(p, owner, repo), &detail); !known {
			return nil, false, gerr
		}
		out = append(out, mapRemoteActionsPolicy(detail))
	}
	return out, true, nil
}

// getActionsPoliciesJSON GETs path into v and returns the next page link.
// known is false on a refusal (nil error, logged) or any other error.
func getActionsPoliciesJSON(rest *api.RESTClient, path string, v any) (string, bool, error) {
	resp, rerr := rest.Request(http.MethodGet, path, nil)
	if rerr != nil {
		if isUnauthorized(rerr) || isNotFound(rerr) || isNetworkFailure(rerr) {
			logRefusedLane("actions policies", rerr)
			return "", false, nil
		}
		return "", false, rerr
	}
	decodeErr := json.NewDecoder(resp.Body).Decode(v)
	closeErr := resp.Body.Close()
	if decodeErr != nil {
		return "", false, decodeErr
	}
	if closeErr != nil {
		return "", false, closeErr
	}
	return nextPageLink(resp.Header.Get("Link")), true, nil
}

// actionsPolicyDetailPath turns a listed policy's _links.self.href into a
// path relative to the API root: the part from "repos/", "orgs/" or
// "enterprises/" on, which works on github.com and GHES (/api/v3/) alike.
// Without a usable link it falls back to the repository's own endpoint.
func actionsPolicyDetailPath(p remoteActionsPolicy, owner, repo string) string {
	href := p.Links.Self.Href
	for _, marker := range []string{"/repos/", "/orgs/", "/enterprises/"} {
		if i := strings.Index(href, marker); i >= 0 {
			return href[i+1:]
		}
	}
	return fmt.Sprintf("repos/%s/%s/actions/policies/%d", owner, repo, p.ID)
}

// mapRemoteActionsPolicy projects one listed policy onto the IR shape. Only
// the restrict_action_events rule is read; other rule types (such as
// restrict_actions_actors) leave HasEventRule false.
func mapRemoteActionsPolicy(p remoteActionsPolicy) ir.ActionsPolicy {
	out := ir.ActionsPolicy{
		Name:        p.Name,
		SourceType:  p.SourceType,
		Enforcement: p.Enforcement,
	}
	if wp := p.Conditions.WorkflowPath; wp != nil {
		out.IncludePaths = wp.Include
		out.ExcludePaths = wp.Exclude
	}
	for _, rule := range p.Rules {
		if rule.Type == "restrict_action_events" {
			out.HasEventRule = true
			out.AllowedEvents = append(out.AllowedEvents, rule.Parameters.AllowedEvents...)
		}
	}
	return out
}
