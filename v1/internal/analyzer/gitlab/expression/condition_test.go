package expression

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestInMergeRequest(t *testing.T) {
	t.Parallel()
	tests := []struct {
		condition string
		want      Truth
	}{
		{condition: "", want: True},
		{condition: `$CI_PIPELINE_SOURCE == "merge_request_event"`, want: True},
		{condition: `"merge_request_event" == $CI_PIPELINE_SOURCE`, want: True},
		{condition: `$CI_PIPELINE_SOURCE == 'push'`, want: False},
		{condition: `$CI_PIPELINE_SOURCE != "schedule"`, want: True},
		{condition: `$CI_PIPELINE_SOURCE =~ /^merge_request/`, want: True},
		{condition: `$CI_PIPELINE_SOURCE =~ /^MERGE/i`, want: True},
		{condition: `$CI_PIPELINE_SOURCE !~ /push|web/`, want: True},
		{condition: `$CI_PIPELINE_SOURCE =~ /(/`},
		{condition: `$CI_PIPELINE_SOURCE =~ $PATTERN`},
		{condition: `$CI_COMMIT_BRANCH`, want: False},
		{condition: `$CI_COMMIT_BRANCH != "main"`, want: True},
		{condition: `$CI_COMMIT_BRANCH =~ /x/`, want: False},
		{condition: `$CI_COMMIT_TAG == null`, want: True},
		{condition: `$CI_MERGE_REQUEST_IID`, want: True},
		{condition: `${CI_MERGE_REQUEST_IID} == null`, want: False},
		{condition: `$CI_MERGE_REQUEST_TITLE =~ /draft/`},
		{condition: `$CI_MERGE_REQUEST_TARGET_BRANCH_NAME == "main"`},
		{condition: `$CI_MERGE_REQUEST_LABELS`},
		{condition: `$CI_MERGE_REQUEST_SOURCE_BRANCH_SHA`},
		{condition: `$CI_MERGE_REQUEST_SOURCE_PROJECT_PATH == $CI_PROJECT_PATH`, want: False},
		{condition: `$CI_PROJECT_ID != $CI_MERGE_REQUEST_SOURCE_PROJECT_ID`, want: True},
		{condition: `$CI_PROJECT_PATH == "acme/app"`},
		{condition: `$CI_PROJECT_PATH =~ /acme/`},
		{condition: `$NIGHTLY`},
		{condition: `$CI_COMMIT_BRANCH != $CI_DEFAULT_BRANCH`, want: True},
		{condition: `$CI_COMMIT_REF_NAME == $CI_DEFAULT_BRANCH`},
		{condition: `$CI_MERGE_REQUEST_APPROVED`},
		{condition: `$CI_COMMIT_BRANCH == "main`},
		{condition: `$CI_COMMIT_BRANCH == '`},
		{condition: `"x"`, want: True},
		{condition: `""`, want: False},
		{condition: `$NIGHTLY && $CI_COMMIT_TAG`, want: False},
		{condition: `$NIGHTLY || $CI_MERGE_REQUEST_IID`, want: True},
		{condition: `$CI_COMMIT_TAG && $NIGHTLY || ($CI_MERGE_REQUEST_IID)`, want: True},
		{condition: `($CI_MERGE_REQUEST_IID`},
		{condition: `$CI_MERGE_REQUEST_IID x`},
		{condition: `== "x"`},
		{condition: strings.Repeat("(", maxDepth+1) + "$CI_COMMIT_TAG" + strings.Repeat(")", maxDepth+1)},
		{condition: `$CI_COMMIT_TAG == "` + strings.Repeat("x", maxLen) + `"`},
	}
	for _, tt := range tests {
		t.Run(tt.condition, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, InMergeRequest(tt.condition))
		})
	}
}

func TestOutsideMergeRequest(t *testing.T) {
	t.Parallel()
	tests := []struct {
		condition string
		want      Truth
	}{
		{condition: "", want: True},
		{condition: `$CI_PIPELINE_SOURCE == "merge_request_event"`, want: False},
		{condition: `"merge_request_event" != $CI_PIPELINE_SOURCE`, want: True},
		{condition: `$CI_PIPELINE_SOURCE == "push"`},
		{condition: `$CI_MERGE_REQUEST_IID`, want: False},
		{condition: `$CI_COMMIT_TAG`},
		{condition: `$CI_DEFAULT_BRANCH`, want: True},
		{condition: `$CI_PIPELINE_SOURCE =~ /^merge_request_event$/`, want: False},
		{condition: `$CI_PIPELINE_SOURCE !~ /^merge_request/`, want: True},
		{condition: `$CI_PIPELINE_SOURCE =~ /./`, want: True},
		{condition: `$CI_PIPELINE_SOURCE =~ /push|web/`},
		{condition: `$CI_PIPELINE_SOURCE == "merge_request_event" || $CI_COMMIT_BRANCH == "main"`},
	}
	for _, tt := range tests {
		t.Run(tt.condition, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, OutsideMergeRequest(tt.condition))
		})
	}
}
