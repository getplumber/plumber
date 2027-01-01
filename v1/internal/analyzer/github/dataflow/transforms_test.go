package dataflow

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTransformsMarshalJSON(t *testing.T) {
	t.Parallel()
	type want struct {
		json string
	}
	tests := []struct {
		name       string
		transforms Transforms
		want       want
	}{
		{name: "none", want: want{json: `[]`}},
		{name: "a whole value in JSON", transforms: InJSON | JSONLiteral, want: want{json: `["json","json_literal"]`}},
		{name: "a part of a value", transforms: InJSON | Extracted, want: want{json: `["json","extracted"]`}},
		{name: "two", transforms: Replaced | InJSON, want: want{json: `["json","replaced"]`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := tt.transforms.MarshalJSON()
			require.NoError(t, err)
			assert.Equal(t, tt.want.json, string(got))
		})
	}
}
