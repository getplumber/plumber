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
		name    string
		entries []string
		want    want
	}{
		{name: "a comment line", entries: []string{"# old: make build && gitleaks detect\n"}},
		{name: "an indented comment line", entries: []string{"echo start\n  # old: make build && gitleaks detect\necho end\n"}, want: want{lines: []string{"echo start", "echo end"}}},
		{name: "a trailing comment", entries: []string{"echo done # gitleaks detect"}, want: want{lines: []string{"echo done"}}},
		{name: "a # in quotes", entries: []string{`echo "a # b" && gitleaks detect`}, want: want{lines: []string{`echo "a # b" && gitleaks detect`}}},
		{name: "a # inside a word", entries: []string{"echo foo#bar && gitleaks detect"}, want: want{lines: []string{"echo foo#bar && gitleaks detect"}}},
		{name: "$#", entries: []string{"echo $# && gitleaks detect"}, want: want{lines: []string{"echo $# && gitleaks detect"}}},
		{name: "a comment after a quote", entries: []string{"echo 'x' # c\ngitleaks detect"}, want: want{lines: []string{"echo 'x'", "gitleaks detect"}}},
		{name: "a comment after ;", entries: []string{"echo a;# c\ngitleaks detect"}, want: want{lines: []string{"echo a;", "gitleaks detect"}}},
		{name: "CRLF", entries: []string{"set -e\r\n./scripts/scan.sh\r\n"}, want: want{lines: []string{"set -e", "./scripts/scan.sh"}}},
		{name: "blank entries", entries: []string{"make build", "  ", "gitleaks detect"}, want: want{lines: []string{"make build", "gitleaks detect"}}},
		{
			name:    "an unterminated quote ends with its line",
			entries: []string{`echo "unterminated # quote` + "\ngitleaks detect # x"},
			want:    want{lines: []string{`echo "unterminated # quote`, "gitleaks detect"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{lines: Lines(tt.entries)})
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
			image, ok := ContainerRunImage(tt.line)
			assert.Equal(t, tt.want, want{image: image, ok: ok})
		})
	}
}

func TestWrapperPaths(t *testing.T) {
	t.Parallel()
	type want struct {
		paths []string
	}
	tests := []struct {
		entry string
		want  want
	}{
		{"./scripts/scan.sh", want{[]string{"scripts/scan.sh"}}},
		{"sh scripts/scan.sh --fast", want{[]string{"scripts/scan.sh"}}},
		{"bash ./ci/secrets.bash", want{[]string{"ci/secrets.bash"}}},
		{"source tools/env.sh", want{[]string{"tools/env.sh"}}},
		{". ./tools/env.sh", want{[]string{"tools/env.sh"}}},
		{"FOO=1 ./scripts/scan.sh", want{[]string{"scripts/scan.sh"}}},
		{"FOO=1", want{}},
		{"=x ./a.sh", want{}},
		{"F-O=1 ./a.sh", want{}},
		{"/usr/local/bin/scan.sh", want{}},
		{"../outside/scan.sh", want{}},
		{"gitleaks detect", want{}},
		{"sh -c \"gitleaks detect\"", want{}},
		{"python scripts/scan.py", want{}},
		{"bash -x ci/scan.sh", want{[]string{"ci/scan.sh"}}},
		{"sh -e ci/scan.sh", want{[]string{"ci/scan.sh"}}},
		{"sh -eu scan.sh", want{[]string{"scan.sh"}}},
		{"bash -euo pipefail scan.sh", want{[]string{"scan.sh"}}},
		{"bash -o pipefail scan.sh", want{[]string{"scan.sh"}}},
		{"bash -- scan.sh", want{[]string{"scan.sh"}}},
		{"bash -c \"./scan.sh\"", want{}},
		{"sh -x -c \"gitleaks detect\"", want{}},
		{"bash -x", want{}},
		{"bash -o", want{}},
		{"cd ci && ./scan.sh", want{[]string{"ci/scan.sh"}}},
		{"make prep && ./scripts/scan.sh", want{[]string{"scripts/scan.sh"}}},
		{"make prep || ./scripts/scan.sh", want{[]string{"scripts/scan.sh"}}},
		{"echo 'a;b' | ./scripts/scan.sh", want{[]string{"scripts/scan.sh"}}},
		{"./scripts/scan.sh;", want{[]string{"scripts/scan.sh"}}},
		{"cd /opt && ./scan.sh", want{}},
		{"cd .. && ./scan.sh", want{}},
		{"cd $DIR && ./scan.sh", want{}},
		{"cd a b && ./scan.sh", want{}},
		{"set -e\n./scripts/scan.sh\n", want{[]string{"scripts/scan.sh"}}},
		{"set -e\r\n./scripts/scan.sh\r\n", want{[]string{"scripts/scan.sh"}}},
		{"cd ci\n./scan.sh\n", want{[]string{"ci/scan.sh"}}},
		{"# ./scripts/scan.sh", want{}},
		{"#./scripts/scan.sh", want{}},
		{"set -e\n# ./scripts/scan.sh\n", want{}},
		{"echo hi # ./scripts/scan.sh", want{}},
		{"# old\n./scripts/scan.sh\n", want{[]string{"scripts/scan.sh"}}},
		{"./ci/setup.sh\n./ci/scan.sh\n", want{[]string{"ci/setup.sh", "ci/scan.sh"}}},
		{"./a.sh && cd ci && ./b.sh; sh c.sh", want{[]string{"a.sh", "ci/b.sh", "ci/c.sh"}}},
		{"./a.sh && cd /opt && ./b.sh", want{[]string{"a.sh"}}},
		{strings.Repeat("cd a && ", 16) + "./x.sh", want{[]string{strings.Repeat("a/", 16) + "x.sh"}}},
		{strings.Repeat("cd a && ", 17) + "./x.sh", want{}},
		{"cd " + strings.Repeat("a", 1024) + " && ./x.sh", want{}},
	}
	for _, tt := range tests {
		t.Run(tt.entry, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{paths: WrapperPaths(tt.entry)})
		})
	}
}

func TestImageKey(t *testing.T) {
	t.Parallel()
	type want struct {
		key string
	}
	tests := []struct {
		ref  string
		want want
	}{
		{"zricethezav/gitleaks:$TAG", want{"docker.io/zricethezav/gitleaks"}},
		{"alpine", want{"docker.io/alpine"}},
		{"docker.io/zricethezav/gitleaks:v8", want{"docker.io/zricethezav/gitleaks"}},
		{"index.docker.io/zricethezav/gitleaks", want{"docker.io/zricethezav/gitleaks"}},
		{"ghcr.io/gitleaks/gitleaks@sha256:abc", want{"ghcr.io/gitleaks/gitleaks"}},
		{"localhost:5000/scan", want{"localhost:5000/scan"}},
		{"localhost/scan", want{"localhost/scan"}},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{key: ImageKey(tt.ref)})
		})
	}
}
