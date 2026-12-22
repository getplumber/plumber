package capability

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLines(t *testing.T) {
	t.Parallel()
	type want struct {
		lines []string
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "a comment line", text: "# old: make build && gitleaks detect\n"},
		{name: "an indented comment line", text: "echo start\n  # old: make build && gitleaks detect\necho end\n", want: want{lines: []string{"echo start", "echo end"}}},
		{name: "a trailing comment", text: "echo done # gitleaks detect", want: want{lines: []string{"echo done"}}},
		{name: "a # in quotes", text: `echo "a # b" && gitleaks detect`, want: want{lines: []string{`echo "a # b" && gitleaks detect`}}},
		{name: "a # inside a word", text: "echo foo#bar && gitleaks detect", want: want{lines: []string{"echo foo#bar && gitleaks detect"}}},
		{name: "$#", text: "echo $# && gitleaks detect", want: want{lines: []string{"echo $# && gitleaks detect"}}},
		{name: "a comment after a quote", text: "echo 'x' # c\ngitleaks detect", want: want{lines: []string{"echo 'x'", "gitleaks detect"}}},
		{name: "a comment after ;", text: "echo a;# c\ngitleaks detect", want: want{lines: []string{"echo a;", "gitleaks detect"}}},
		{name: "CRLF", text: "set -e\r\n./scripts/scan.sh\r\n", want: want{lines: []string{"set -e", "./scripts/scan.sh"}}},
		{name: "blank lines", text: "make build\n  \ngitleaks detect", want: want{lines: []string{"make build", "gitleaks detect"}}},
		{
			name: "an unterminated quote ends with its line",
			text: `echo "unterminated # quote` + "\ngitleaks detect # x",
			want: want{lines: []string{`echo "unterminated # quote`, "gitleaks detect"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{lines: lines(tt.text)})
		})
	}
}

func TestContainerRunImage(t *testing.T) {
	t.Parallel()
	type want struct {
		image string
		ok    bool
	}
	tests := []struct {
		line string
		want want
	}{
		{"docker run --rm gcr.io/go-containerregistry/crane copy a b", want{"gcr.io/go-containerregistry/crane", true}},
		{"docker run -dit --network=host --platform linux/amd64 img:1 arg", want{"img:1", true}},
		{"podman run -itd -u 1000 -w /d --mount type=bind,src=.,dst=/d img2 run x", want{"img2", true}},
		{"nerdctl run -p 80:80 --pull always --privileged --init img3", want{"img3", true}},
		{"docker run -P --read-only -q --oom-kill-disable --no-healthcheck --sig-proxy img4", want{"img4", true}},
		{`docker run -e "K=V" 'img5:1' x`, want{"img5:1", true}},
		{`docker run --rm -v "$PWD:/pwd" --entrypoint gitleaks zricethezav/gitleaks:v8 detect`, want{"zricethezav/gitleaks:v8", true}},
		{`sh -c "nerdctl run --rm zricethezav/gitleaks:v8.18.0"`, want{"zricethezav/gitleaks:v8.18.0", true}},
		{"sudo /usr/bin/docker run img6", want{"img6", true}},
		{"docker run --rm alpine:3 sh -c 'docker run inner'", want{"alpine:3", true}},
		{`docker run "" x`, want{}},
		{"docker run --rm -it -v a:b", want{}},
		{"docker run", want{}},
		{"docker run -v", want{}},
		{"docker build -t trufflesecurity/trufflehog:latest .", want{}},
		{"echo run img", want{}},
	}
	for _, tt := range tests {
		t.Run(tt.line, func(t *testing.T) {
			t.Parallel()
			image, ok := containerRunImage(strings.Fields(tt.line))
			assert.Equal(t, tt.want, want{image: image, ok: ok})
		})
	}
}
