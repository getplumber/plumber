//go:build cli

package local

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

const (
	closedPort = "http://127.0.0.1:9"
	noOrigin   = "none"
	cloneHead  = "0123456789abcdef0123456789abcdef01234567"
)

type sandbox struct {
	root  string
	work  string
	home  string
	extra []string
}

func newSandbox(t *testing.T, tt cliCase) *sandbox {
	t.Helper()
	root := t.TempDir()
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	sb := &sandbox{root: root, work: filepath.Join(root, "work"), home: filepath.Join(root, "home"), extra: tt.env}
	if err := os.Mkdir(sb.home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(sb.work, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, in := range tt.inputs {
		copyInput(t, filepath.Join("testdata", "inputs", in), filepath.Join(sb.work, in))
	}
	if tt.clone != "" {
		writeClone(t, sb.work, tt.clone)
	}
	return sb
}

func writeClone(t *testing.T, dir, origin string) {
	t.Helper()
	config := "[core]\n\trepositoryformatversion = 0\n"
	if origin != noOrigin {
		config += "[remote \"origin\"]\n\turl = " + origin + "\n"
	}
	files := map[string]string{
		"HEAD":            "ref: refs/heads/main\n",
		"config":          config,
		"refs/heads/main": cloneHead + "\n",
	}
	for name, content := range files {
		path := filepath.Join(dir, ".git", filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func (sb *sandbox) env() []string {
	return append([]string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + sb.home,
		"XDG_CACHE_HOME=" + filepath.Join(sb.home, ".cache"),
		"XDG_CONFIG_HOME=" + filepath.Join(sb.home, ".config"),
		"GH_CONFIG_DIR=" + filepath.Join(sb.home, "gh"),
		"TMPDIR=" + sb.root,
		"TERM=dumb",
		"HTTPS_PROXY=" + closedPort,
		"HTTP_PROXY=" + closedPort,
		"ALL_PROXY=" + closedPort,
		"NO_PROXY=",
	}, sb.extra...)
}

func (sb *sandbox) readFiles(paths []string) (map[string]string, error) {
	var contents map[string]string
	for _, p := range paths {
		data, err := os.ReadFile(filepath.Join(sb.work, p))
		if err != nil {
			return nil, fmt.Errorf("read output file %s: %w", p, err)
		}
		if contents == nil {
			contents = make(map[string]string)
		}
		contents[p] = string(data)
	}
	return contents, nil
}

func (sb *sandbox) runPlumber(ctx context.Context, args []string) (stdout, stderr string, code int) {
	cmd := exec.CommandContext(ctx, plumberBin, args...)
	cmd.Dir, cmd.Env = sb.work, sb.env()
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err := cmd.Run()
	if err == nil {
		return o.String(), e.String(), 0
	}
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		return o.String(), e.String(), exitErr.ExitCode()
	}
	return o.String(), e.String() + err.Error(), -1
}

var (
	timestamp = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})?`)
	urnUUID   = regexp.MustCompile(`urn:uuid:[0-9a-f-]{36}`)
	epochMs   = regexp.MustCompile(`\b1[78]\d{11}\b`)
	goVersion = regexp.MustCompile(`\bgo1\.\d+(\.\d+)?((rc|beta)\d+)?\b`)
)

func (sb *sandbox) normalize(s string) string {
	cache := filepath.Join(sb.home, ".cache")
	if runtime.GOOS == "darwin" {
		cache = filepath.Join(sb.home, "Library", "Caches")
	}
	s = strings.NewReplacer(cache, "<CACHE>", sb.work, "<WORK>", sb.home, "<HOME>", sb.root, "<TMP>").Replace(s)
	s = timestamp.ReplaceAllString(s, "<TIME>")
	s = epochMs.ReplaceAllString(s, "<EPOCH>")
	s = goVersion.ReplaceAllString(s, "<GO>")
	return urnUUID.ReplaceAllString(s, "urn:uuid:<UUID>")
}

func (sb *sandbox) newGolden(tt cliCase, stdout, stderr string, code int) (*golden, error) {
	command := plumberCall(tt.args)
	files, err := sb.readFiles(tt.outputFiles)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", command, err)
	}
	for p, data := range files {
		files[p] = sb.normalize(data)
	}
	return &golden{
		Command: sb.normalize(command),
		Exit:    code,
		Stdout:  sb.normalize(stdout),
		Stderr:  sb.normalize(stderr),
		Files:   files,
	}, nil
}

func copyInput(t *testing.T, src, dst string) {
	t.Helper()
	info, err := os.Stat(src)
	if err != nil {
		t.Fatal(err)
	}
	if info.IsDir() {
		err = os.CopyFS(dst, os.DirFS(src))
	} else {
		var data []byte
		if data, err = os.ReadFile(src); err == nil {
			err = os.WriteFile(dst, data, 0o644)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
}
