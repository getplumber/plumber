package project

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func TestMemberQuota(t *testing.T) {
	t.Parallel()
	type want struct {
		name, policy string
		needs        []check.Need
		input        any
	}
	tests := []struct {
		name string
		cfg  configgitlab.MemberQuota
		doc  *document.Document
		want want
	}{
		{
			name: "a bound: the members are read",
			cfg:  configgitlab.MemberQuota{Enabled: true, OwnerMax: new(2)},
			doc:  &document.Document{Members: model.MemberCounts{Owner: 3, Total: 9}},
			want: want{
				name: "member_quota", policy: "gitlab.project.member_quota", needs: []check.Need{need.Members},
				input: memberQuotaInput{Members: model.MemberCounts{Owner: 3, Total: 9}, Config: configgitlab.MemberQuota{Enabled: true, OwnerMax: new(2)}},
			},
		},
		{
			name: "no bound: nothing to read",
			cfg:  configgitlab.MemberQuota{Enabled: true},
			doc:  &document.Document{},
			want: want{name: "member_quota", policy: "gitlab.project.member_quota", input: memberQuotaInput{Config: configgitlab.MemberQuota{Enabled: true}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := MemberQuota(tt.cfg)
			input, err := ck.Input(tt.doc)
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{name: ck.Name, policy: ck.Policy, needs: ck.Needs, input: input})
		})
	}
}
