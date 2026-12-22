package gitlab

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

const membersPath = "/api/v4/projects/1/members/all?page=1&per_page=100"

func TestReaderMembers(t *testing.T) {
	t.Parallel()
	developer := func(page, i int) string {
		return fmt.Sprintf(`{"username": "u%d-%d", "state": "active", "access_level": 30}`, page, i)
	}
	type want struct {
		counts   model.MemberCounts
		requests int
		reason   string
	}
	tests := []struct {
		name   string
		routes map[string]route
		want   want
	}{
		{
			name:   "every page",
			routes: pages(membersPath, 2, developer),
			want:   want{counts: model.MemberCounts{Developer: 200, Total: 200}, requests: 2},
		},
		{
			name:   "2000 members are counted",
			routes: pages(membersPath, 20, developer),
			want:   want{counts: model.MemberCounts{Developer: 2000, Total: 2000}, requests: 20},
		},
		{
			name:   "over 2000 members, and GitLab doesn't give the total",
			routes: pages(membersPath, 21, developer),
			want:   want{requests: 21, reason: "the project has over 2000 members"},
		},
		{
			name:   "GitLab gives a total over 2000: one request",
			routes: withRoutes(map[string]route{membersPath: {body: `[{"username": "a", "access_level": 30}]`, header: map[string]string{"X-Total": "3502", "X-Next-Page": "2"}}}),
			want:   want{requests: 1, reason: "the project has over 2000 members"},
		},
		{name: "refused", routes: withRoutes(map[string]route{membersPath: refused}), want: want{requests: 1, reason: "missing right"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, got := server(t, tt.routes)
			counts, err := testReader(t, srv, &bytes.Buffer{}).members(t.Context())
			result := want{counts: counts, requests: len(got.get()) - 2}
			if err != nil {
				result.reason = reason(err)
			}
			assert.Equal(t, tt.want, result)
		})
	}
}

func TestCountMembers(t *testing.T) {
	t.Parallel()
	type want struct {
		counts model.MemberCounts
	}
	tests := []struct {
		name string
		list []member
		want want
	}{
		{name: "none"},
		{
			name: "each role, and the total with the others",
			list: []member{
				{AccessLevel: gitlab.OwnerPermissions},
				{AccessLevel: gitlab.MaintainerPermissions}, {AccessLevel: gitlab.MaintainerPermissions},
				{AccessLevel: gitlab.DeveloperPermissions},
				{AccessLevel: gitlab.ReporterPermissions}, {AccessLevel: gitlab.GuestPermissions},
			},
			want: want{counts: model.MemberCounts{Owner: 1, Maintainer: 2, Developer: 1, Total: 6}},
		},
		{name: "someone without access", list: []member{{State: "blocked", AccessLevel: gitlab.OwnerPermissions}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{counts: countMembers(tt.list)})
		})
	}
}

func TestHoldsAccess(t *testing.T) {
	t.Parallel()
	type want struct {
		holds bool
	}
	tests := []struct {
		name   string
		member member
		want   want
	}{
		{name: "active", member: member{Username: "ada", State: "active", MembershipState: "active"}, want: want{holds: true}},
		{name: "deactivated: signing in is enough", member: member{Username: "ada", State: "deactivated"}, want: want{holds: true}},
		{name: "no state, on an old GitLab", member: member{Username: "ada"}, want: want{holds: true}},
		{name: "a name that looks like a bot", member: member{Username: "project_bot_fan"}, want: want{holds: true}},
		{name: "blocked", member: member{State: "blocked"}},
		{name: "blocked by LDAP", member: member{State: "ldap_blocked"}},
		{name: "banned", member: member{State: "banned"}},
		{name: "waiting for an administrator", member: member{State: "blocked_pending_approval"}},
		{name: "membership not approved yet", member: member{State: "active", MembershipState: "awaiting"}},
		{name: "a project token", member: member{Username: "project_12_bot_a1B2", State: "active"}},
		{name: "a group token from before 14.0", member: member{Username: "group_12_bot3", State: "active"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{holds: holdsAccess(tt.member)})
		})
	}
}
