package members

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configproject "github.com/getplumber/plumber/v1/internal/config/gitlab/project"
)

func TestQuota(t *testing.T) {
	t.Parallel()
	type want struct {
		name, policy string
		needs        []check.Need
		input        any
	}
	tests := []struct {
		name string
		cfg  configproject.MemberQuota
		doc  *document.Document
		want want
	}{
		{
			name: "a bound: the members are read",
			cfg:  configproject.MemberQuota{Enabled: true, OwnerMax: new(2)},
			doc:  &document.Document{Members: model.MemberCounts{Owner: 3, Total: 9}},
			want: want{
				name: "quota", policy: "gitlab.project.members.quota", needs: []check.Need{need.Members},
				input: memberQuotaInput{Members: model.MemberCounts{Owner: 3, Total: 9}, Config: configproject.MemberQuota{Enabled: true, OwnerMax: new(2)}},
			},
		},
		{
			name: "no bound: nothing to read",
			cfg:  configproject.MemberQuota{Enabled: true},
			doc:  &document.Document{},
			want: want{name: "quota", policy: "gitlab.project.members.quota", input: memberQuotaInput{Config: configproject.MemberQuota{Enabled: true}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := Quota(tt.cfg)
			input, err := ck.Input(tt.doc)
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{name: ck.Name, policy: ck.Policy, needs: ck.Needs, input: input})
		})
	}
}
