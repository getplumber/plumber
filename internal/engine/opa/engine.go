// Package opa wraps the Open Policy Agent runtime for Plumber's rule engine.
// Each policy is a Rego module evaluated against an ir.NormalizedPipeline and
// emits violations through the shared "deny" rule.
//
// This is the Phase 0 scaffold: it can load in-memory modules and return
// findings. Embedded policy discovery, user-policy overrides, and reporter
// integration land in later phases.
package opa

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"github.com/getplumber/plumber/finding/identity"
	"github.com/getplumber/plumber/internal/ir"
	policylib "github.com/getplumber/plumber/policies/lib"
)

// Finding is a single rule violation emitted by a policy.
// File and Line, when populated, point at the exact location of the
// offending job in the source workflow/pipeline file so editors and
// terminals can render a clickable file:line link.
//
// Data carries policy-specific structured payload (variable name,
// affected image link, location, …) emitted by the Rego rule next
// to the canonical fields. It serialises inline at the top level so
// downstream consumers can read both the human message and the
// machine-parseable evidence on the same finding object.
type Finding struct {
	Code     string `json:"-"`
	Severity string `json:"-"`
	Message  string `json:"-"`
	Job      string `json:"-"`
	File     string `json:"-"`
	Line     int    `json:"-"`
	// URL is a clickable pointer to the offending file/line, populated at
	// output time (not by Rego). In CI it is the remote blob URL on the
	// host forge; locally it is the absolute filesystem path with the
	// :line suffix that VS Code / iTerm recognise as a source reference.
	// Empty when no useful link can be built (missing file/line, etc.).
	URL string `json:"-"`
	// Fingerprint is a stable, line-independent identifier for this finding,
	// stamped once by StampFingerprints so every output format carries the same
	// value and a consumer can track the same finding across runs even as line
	// numbers drift. Empty until stamped, and for codeless findings.
	Fingerprint string `json:"-"`
	// Dismissed is set by control.MarkDismissed when the platform served this finding's identity
	// as dismissed (#447); never emitted by MarshalJSON (the platform hashes that object) and
	// never a status: pass|fail|not_evaluable is frozen.
	Dismissed bool `json:"-"`
	// Policies names the platform policies that reported this finding, set
	// only on the deduplicated union the security-report writers (SARIF, the
	// GitLab SAST report) build for a platform-mode run: one alert per
	// finding, tagged with every policy it belongs to. Empty on every
	// evaluated finding, and never serialised - MarshalJSON below enumerates
	// the fields it emits, so the finding object the platform hashes into an
	// identity (#467) is untouched by this.
	Policies []string `json:"-"`
	// Subject is what an entry-role finding reports as its entry (an
	// untrusted expression, a checkout ref, an include at its ref) when the
	// rule's other fields do not already name it. Lifted out of the Rego
	// object like the canonical fields above and never emitted by
	// MarshalJSON, so no output changes shape because a rule names it.
	Subject string         `json:"-"`
	Data    map[string]any `json:"-"`
}

// MarshalJSON flattens the canonical fields and the Data payload into
// a single object so structured keys appear at the top level (the
// shape pre-Rego consumers parsed). Empty canonical fields are
// omitted, mirroring the previous `omitempty` tags.
func (f Finding) MarshalJSON() ([]byte, error) {
	out := map[string]any{}
	for k, v := range f.Data {
		out[k] = v
	}
	if f.Code != "" {
		out["code"] = f.Code
	}
	if f.Severity != "" {
		out["severity"] = f.Severity
	}
	if f.Message != "" {
		out["message"] = f.Message
	}
	if f.Job != "" {
		out["job"] = f.Job
	}
	if f.File != "" {
		out["file"] = f.File
	}
	if f.Line != 0 {
		out["line"] = f.Line
	}
	if f.URL != "" {
		out["url"] = f.URL
	}
	if f.Fingerprint != "" {
		out["fingerprint"] = f.Fingerprint
	}
	return json.Marshal(out)
}

// Identity returns the finding's identity field set: the fields the shared
// recipe selects as identifying this one finding instance across runs, as data.
// ok is false for a codeless finding, which has no identity.
//
// The selection lives in finding/identity because Plumber is not its only
// consumer: a platform grouping findings into long-lived issues needs the same
// answer, and a second list maintained alongside this one would drift.
func (f Finding) Identity() (identity.Fields, bool) {
	return identity.Of(f.identityInput())
}

// identityInput projects a finding onto the view the recipe reads. Line and URL
// are not passed on: they move whenever unrelated code above the finding is
// edited, and the whole point of the fingerprint is to survive that drift.
func (f Finding) identityInput() identity.Finding {
	return identity.Finding{
		Code:    f.Code,
		File:    f.File,
		Job:     f.Job,
		Message: f.Message,
		Data:    f.Data,
	}
}

// IdentityInput is the exported form of identityInput, for a caller outside this package that
// needs the identity recipe's own view of the finding: the control package hashes it against the
// platform's served dismissed_issues (#447) without duplicating the field selection.
func (f Finding) IdentityInput() identity.Finding {
	return f.identityInput()
}

// computeFingerprint hashes the identity field set above into the short, stable
// identifier every output format carries. It is the same selection, so the
// fingerprint and the platform's grouping key can never disagree about which
// findings are the same finding. Codeless findings get no fingerprint.
func computeFingerprint(f Finding) string {
	return identity.Fingerprint(f.identityInput())
}

// repoRelative rewrites an absolute path recorded by a collector into a
// repository-relative, forward-slashed one, relative to root. The GitHub
// collector stores absolute paths rooted at the repository (not the
// process's working directory — see StampFingerprints), and Finding.File is
// one of the hashed identity segments, so leaving it raw makes the same
// finding hash differently on a laptop and on a runner. Paths already
// relative pass through unchanged. A path outside root (or an empty root) is
// left alone: there is no correct relative form for it, and an unstable
// identity is still better than a wrong path.
func repoRelative(file, root string) string {
	file = strings.TrimPrefix(file, "./")
	if file == "" || !filepath.IsAbs(file) {
		return filepath.ToSlash(file)
	}
	if root == "" {
		return filepath.ToSlash(file)
	}
	rel, err := filepath.Rel(root, file)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return filepath.ToSlash(file)
	}
	return filepath.ToSlash(rel)
}

// StampFingerprints sets Fingerprint on every finding in place. Along the
// way it also rewrites File in place to a repository-relative path (see
// repoRelative), because the fingerprint is computed from the (possibly
// just-rewritten) File — so both mutations are part of this call's contract,
// not just the one named in the function's own name. Call it once, after
// findings are finalized, so all output writers read the same File and
// Fingerprint values.
//
// root is the repository root absolute File paths should be relativized
// against. Pass the collector's own root (e.g. conf.GitRepoRoot) rather than
// the process's current working directory: a collector that walks a
// configured repo root (the GitHub collector walks conf.GitRepoRoot) keeps
// recording paths relative to that root regardless of which subdirectory
// Plumber was invoked from, and relativizing against os.Getwd() instead would
// make the fingerprint depend on the invocation directory again — reopening
// the machine-dependence problem this function exists to close. When root is
// unknown, pass "" and StampFingerprints falls back to os.Getwd().
func StampFingerprints(findings []Finding, root string) {
	if root == "" {
		if wd, err := os.Getwd(); err == nil {
			root = wd
		}
	}
	for i := range findings {
		findings[i].File = repoRelative(findings[i].File, root)
		findings[i].Fingerprint = computeFingerprint(findings[i])
	}
}

// UnmarshalJSON splits an incoming flat object into the canonical
// fields and the Data bag. Unknown keys land in Data so they survive
// a round-trip even when added by future rules.
func (f *Finding) UnmarshalJSON(b []byte) error {
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if v, ok := raw["code"].(string); ok {
		f.Code = v
		delete(raw, "code")
	}
	if v, ok := raw["severity"].(string); ok {
		f.Severity = v
		delete(raw, "severity")
	}
	if v, ok := raw["message"].(string); ok {
		f.Message = v
		delete(raw, "message")
	}
	if v, ok := raw["fingerprint"].(string); ok {
		f.Fingerprint = v
		delete(raw, "fingerprint")
	}
	if v, ok := raw["job"].(string); ok {
		f.Job = v
		delete(raw, "job")
	}
	if v, ok := raw["file"].(string); ok {
		f.File = v
		delete(raw, "file")
	}
	if v, ok := raw["line"].(float64); ok {
		f.Line = int(v)
		delete(raw, "line")
	}
	if v, ok := raw["url"].(string); ok {
		f.URL = v
		delete(raw, "url")
	}
	if v, ok := raw["subject"].(string); ok {
		f.Subject = v
		delete(raw, "subject")
	}
	if len(raw) > 0 {
		f.Data = raw
	}
	return nil
}

// Engine evaluates Rego policies against an IR pipeline.
type Engine struct {
	modules map[string]string
}

// New returns an Engine with no policies loaded.
func New() *Engine {
	return &Engine{modules: make(map[string]string)}
}

// LoadModule registers a Rego module under the given logical name. The name
// must match the module's package path (the "deny" rule is queried at
// data.<name>.deny).
func (e *Engine) LoadModule(name, source string) {
	e.modules[name] = source
}

// LoadFromFSFiltered loads every .rego file at the root of fsys. The
// module's logical name is the file's base name without its extension.
// Nested subdirectories are ignored.
//
// skip is an optional predicate: when it is non-nil and returns true
// for a (filename, content) pair, that file is excluded from the
// engine — it never executes, never produces findings, never costs
// evaluation time. Used to gate dev-side benched policies out of
// production runs without touching the policy files themselves. Pass
// nil to load everything.
func (e *Engine) LoadFromFSFiltered(fsys fs.FS, skip func(filename string, content []byte) bool) error {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return fmt.Errorf("read policies dir: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		fileName := entry.Name()
		if !strings.HasSuffix(fileName, ".rego") {
			continue
		}
		content, err := fs.ReadFile(fsys, fileName)
		if err != nil {
			return fmt.Errorf("read policy %q: %w", fileName, err)
		}
		if skip != nil && skip(fileName, content) {
			continue
		}
		e.LoadModule(strings.TrimSuffix(fileName, ".rego"), string(content))
	}
	return nil
}

// FindingsObserver is the hook that, when non-nil, receives every finding slice Evaluate
// returns. It exists for the identity harness in policies_test, which must
// see every emission the test suite produces to prove each control keeps
// emitting the fields its declared identity depends on. Production code never
// sets it; the harness sets it in TestMain before m.Run and clears it after,
// so the write happens-before every read and no lock is needed. It is a
// settable var rather than a Set* function so the whole-program deadcode gate
// (make deadcode) does not read a test-only setter as unreachable.
var FindingsObserver func([]Finding)

func notifyFindingsObserver(fs []Finding) {
	if FindingsObserver != nil {
		FindingsObserver(fs)
	}
}

// ModuleError is one policy module that failed to evaluate: the module name
// (the .rego file name without its extension) and the engine's own error.
type ModuleError struct {
	Module string
	Err    error
}

// EvaluateModules runs every loaded policy against pipeline and returns the
// aggregated findings of the modules that evaluated, plus one ModuleError
// per module that did not. A failing module never takes the others' findings
// with it (#489): the caller decides what a failure means for the run (the
// analysis degrades the failed policy's controls; the test suites fail on
// any failure through their evaluateStrict helpers). The error return is
// reserved for the cases where nothing could run at all (a nil pipeline, an
// input that could not be built). Policies see a two-field input:
//
//	input.pipeline  - the NormalizedPipeline
//	input.config    - an arbitrary map forwarded from .plumber.yaml
//
// config may be nil. Pipeline must not be nil.
func (e *Engine) EvaluateModules(ctx context.Context, pipeline *ir.NormalizedPipeline, config map[string]any) ([]Finding, []ModuleError, error) {
	if pipeline == nil {
		return nil, nil, fmt.Errorf("evaluate: nil pipeline")
	}

	input, err := buildInput(pipeline, config)
	if err != nil {
		return nil, nil, fmt.Errorf("evaluate: build input: %w", err)
	}

	names := make([]string, 0, len(e.modules))
	for name := range e.modules {
		names = append(names, name)
	}
	sort.Strings(names)

	var findings []Finding
	var failed []ModuleError
	for _, name := range names {
		source := e.modules[name]
		moduleFindings, err := evalModule(ctx, name, source, input)
		if err != nil {
			failed = append(failed, ModuleError{Module: name, Err: err})
			continue
		}
		findings = append(findings, moduleFindings...)
	}
	enrichFindingsWithJobLocation(findings, pipeline)
	sortFindingsInPlace(findings)
	notifyFindingsObserver(findings)
	return findings, failed, nil
}

// ModuleSource returns the source of a loaded module by name, so a caller
// can read which issue codes a failed module declares.
func (e *Engine) ModuleSource(name string) (string, bool) {
	source, ok := e.modules[name]
	return source, ok
}

// sortFindingsInPlace orders findings deterministically for stable JSON and CLI output.
func sortFindingsInPlace(findings []Finding) {
	slices.SortFunc(findings, compareFindings)
}

func compareFindings(a, b Finding) int {
	return cmp.Or(
		cmp.Compare(a.Code, b.Code),
		cmp.Compare(a.Job, b.Job),
		cmp.Compare(a.File, b.File),
		cmp.Compare(a.Line, b.Line),
		cmp.Compare(a.Severity, b.Severity),
		cmp.Compare(a.Message, b.Message),
		bytes.Compare(marshalDataForSort(a.Data), marshalDataForSort(b.Data)),
	)
}

func marshalDataForSort(d map[string]any) []byte {
	if len(d) == 0 {
		return []byte("{}")
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return []byte{}
	}
	return raw
}

// docURLBase is the canonical issues documentation root. Every
// finding gets a `docUrl` derived from its code so consumers (CI
// gates, dashboards, MR comments) can link back without hard-coding
// the format on their side.
const docURLBase = "https://getplumber.io/docs/cli/issues/"

// enrichFindingsWithJobLocation fills File and Line on every finding
// whose Job field matches a job in the pipeline — saves every policy
// from having to emit those fields manually. A policy may still set
// File/Line explicitly if it has a more precise location (e.g. a
// specific step line): in that case the explicit value wins. Also
// stamps `docUrl` on every finding's Data bag.
func enrichFindingsWithJobLocation(findings []Finding, pipeline *ir.NormalizedPipeline) {
	for i := range findings {
		f := &findings[i]
		if f.Code != "" {
			if f.Data == nil {
				f.Data = map[string]any{}
			}
			if _, has := f.Data["docUrl"]; !has {
				f.Data["docUrl"] = docURLBase + f.Code
			}
		}
	}
	if pipeline == nil {
		return
	}
	byName := make(map[string]*ir.Job, len(pipeline.Jobs))
	for i := range pipeline.Jobs {
		byName[pipeline.Jobs[i].Name] = &pipeline.Jobs[i]
	}
	for i := range pipeline.HiddenJobs {
		byName[pipeline.HiddenJobs[i].Name] = &pipeline.HiddenJobs[i]
	}
	for i := range findings {
		f := &findings[i]
		if f.Job == "" {
			continue
		}
		job, ok := byName[f.Job]
		if !ok {
			continue
		}
		// Resolve the step name for action-level findings. Rules emit the
		// action's own `uses:` line, so matching on it is exact within this
		// scan; what gets stored is the step NAME, which (unlike the line)
		// survives edits above it. Two steps in the same job referencing the
		// same action are otherwise indistinguishable, so this is what keeps
		// their fingerprints apart. Runs before the Line fallback below so a
		// job-level finding never matches an action by the job header line.
		// A nested entry shares the line of the workflow step that pulled it
		// in (spec 2026-10-16 R9), so a finding carrying definedIn matches
		// the entry with that DefinedIn, and a finding without it never
		// takes a nested entry's name: every direct identity is unchanged.
		if f.Line != 0 {
			definedIn, _ := f.Data["definedIn"].(string)
			for k := range job.Uses {
				u := job.Uses[k]
				match := u.Line == f.Line && !u.Nested
				if definedIn != "" {
					match = u.DefinedIn == definedIn
				}
				if !match || u.Name == "" {
					continue
				}
				if f.Data == nil {
					f.Data = map[string]any{}
				}
				if _, has := f.Data["step"]; !has {
					f.Data["step"] = u.Name
				}
				break
			}
		}
		anchor := job
		if job.Nested {
			anchor = nestedAnchor(byName, job)
			markNestedJob(f, job)
			// A rule naming the called workflow's own file would put the
			// finding outside the scanned repository (R9): it moves to the
			// anchor, the callee's line staying in definedIn.
			if f.File == job.OriginFile {
				f.File, f.Line = "", 0
			}
		}
		if f.File == "" {
			f.File = anchor.OriginFile
		}
		if f.Line == 0 {
			f.Line = anchor.OriginLine
		}
	}
}

// nestedAnchor is the job of the scanned repository a job appended from
// another repository's workflow runs for: up its callers to the first job
// that is not nested, the user's edit point (spec 2026-10-16, R9). With no
// Callers the calling job is the name without its last segment (the
// resolution names an appended job <caller>/<callee job>). The job itself
// when no caller is known.
func nestedAnchor(byName map[string]*ir.Job, job *ir.Job) *ir.Job {
	cur := job
	for range len(byName) {
		if !cur.Nested {
			break
		}
		up := ""
		if len(cur.Callers) > 0 {
			up = cur.Callers[0].Job
		} else if i := strings.LastIndex(cur.Name, "/"); i > 0 {
			up = cur.Name[:i]
		}
		next, ok := byName[up]
		if !ok {
			break
		}
		cur = next
	}
	if cur.Nested {
		return job
	}
	return cur
}

// markNestedJob copies a nested job's provenance into its finding when the
// rule did not: nested, the chain of calls, and the callee's own line.
func markNestedJob(f *Finding, job *ir.Job) {
	if f.Data == nil {
		f.Data = map[string]any{}
	}
	if _, has := f.Data["nested"]; !has {
		f.Data["nested"] = true
	}
	if _, has := f.Data["via"]; !has && len(job.Via) > 0 {
		via := make([]any, len(job.Via))
		for i, v := range job.Via {
			via[i] = v
		}
		f.Data["via"] = via
	}
	if _, has := f.Data["definedIn"]; !has {
		if d := ir.WorkflowDefinedIn(job.OriginFile, job.OriginLine); d != "" {
			f.Data["definedIn"] = d
		}
	}
}

// buildInput JSON round-trips the IR so OPA sees a plain map (no Go pointers
// or tagged fields) and nests it under "pipeline" together with the caller
// config under "config".
func buildInput(pipeline *ir.NormalizedPipeline, config map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(pipeline)
	if err != nil {
		return nil, err
	}
	var pipelineMap map[string]any
	if err := json.Unmarshal(raw, &pipelineMap); err != nil {
		return nil, err
	}
	return map[string]any{
		"pipeline": pipelineMap,
		"config":   config,
	}, nil
}

// EvaluateSituation evaluates the situation module on the same input the
// controls see and returns data.situation.result as raw JSON. The module is
// compiled alone, like every control module; it cannot import them and they
// cannot import it. An undefined result is an error: the facts layer must
// always answer, even with empty jobs.
func (e *Engine) EvaluateSituation(ctx context.Context, source string, pipeline *ir.NormalizedPipeline, config map[string]any) (json.RawMessage, error) {
	if config == nil {
		config = map[string]any{}
	}
	input, err := buildInput(pipeline, config)
	if err != nil {
		return nil, fmt.Errorf("situation input: %w", err)
	}
	pq, err := prepared(ctx, "data.situation.result", "situation", source)
	if err != nil {
		return nil, fmt.Errorf("situation eval: %w", err)
	}
	rs, err := pq.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return nil, fmt.Errorf("situation eval: %w", err)
	}
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return nil, fmt.Errorf("situation eval: data.situation.result is undefined")
	}
	raw, err := json.Marshal(rs[0].Expressions[0].Value)
	if err != nil {
		return nil, fmt.Errorf("situation result: %w", err)
	}
	return raw, nil
}

// libraryModules is the shared Rego library (policies/lib), compiled with
// the policy modules that reference data.lib so a rule can import
// data.lib.<name>. It is read and parsed once: a rule that imports it
// pays the compile, never a re-parse. A library that does not parse is an
// error of every rule that imports it, never a silent empty library.
var libraryModules = sync.OnceValues(func() ([]*ast.Module, error) {
	entries, err := fs.ReadDir(policylib.FS, ".")
	if err != nil {
		return nil, fmt.Errorf("read the rego library: %w", err)
	}
	var out []*ast.Module
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".rego") {
			continue
		}
		src, err := fs.ReadFile(policylib.FS, e.Name())
		if err != nil {
			return nil, fmt.Errorf("read the rego library: %w", err)
		}
		m, err := ast.ParseModuleWithOpts("lib/"+e.Name(), string(src), ast.ParserOptions{RegoVersion: ast.DefaultRegoVersion})
		if err != nil {
			return nil, fmt.Errorf("parse the rego library: %w", err)
		}
		out = append(out, m)
	}
	return out, nil
})

// usesLibrary reports whether a policy source references the shared
// library (an import of data.lib or a direct data.lib reference).
func usesLibrary(source string) bool {
	return strings.Contains(source, "data.lib")
}

func evalModule(ctx context.Context, name, source string, input map[string]any) ([]Finding, error) {
	pq, err := prepared(ctx, fmt.Sprintf("data.%s.deny", name), name, source)
	if err != nil {
		return nil, err
	}
	rs, err := pq.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return nil, err
	}
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return nil, nil
	}
	raw, err := json.Marshal(rs[0].Expressions[0].Value)
	if err != nil {
		return nil, fmt.Errorf("marshal findings: %w", err)
	}
	var findings []Finding
	if err := json.Unmarshal(raw, &findings); err != nil {
		return nil, fmt.Errorf("unmarshal findings: %w", err)
	}
	return findings, nil
}
