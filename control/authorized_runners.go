package control

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/getplumber/plumber/capability/capdecl"
	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/internal/ir"
)

// controlAuthorizedRunners is the .plumber.yaml key of jobsMustRunOnAuthorizedRunners.
const controlAuthorizedRunners = "jobsMustRunOnAuthorizedRunners"

// The verdict statuses the rule turns into findings.
const (
	runnerUnauthorized = "unauthorized"
	runnerUnknowable   = "unknowable"
)

// runnerVerdict is the judgement of one runner a job in scope asks for (one per matrix
// combination when its runs-on reads matrix values). The rule
// (policies/jobs_authorized_runners.rego) emits ISSUE-511 for an unauthorized verdict and
// ISSUE-512 for an unknowable one; a job that passes has no verdict.
type runnerVerdict struct {
	Status  string `json:"status"`
	Job     string `json:"job"`
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"`
	Runner  string `json:"runner"`
	Message string `json:"message"`
}

// ghExpressionSpan is one `${{ ... }}` expression of a GitHub label.
// (?s): an expression may run over several lines (`runs-on: |-` block).
var ghExpressionSpan = regexp.MustCompile(`(?s)\$\{\{.*?\}\}`)

// glVariableSpan is one `$VAR`, `${VAR}` or `%VAR%` reference of a GitLab tag, the three
// forms GitLab expands.
var glVariableSpan = regexp.MustCompile(`\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%`)

// expressionWhitespace is the whitespace inside `${{ }}`, normalized away so
// `${{github.run_id}}` and `${{ github.run_id }}` are one label.
var expressionWhitespace = regexp.MustCompile(`(?s)\$\{\{\s*(.*?)\s*\}\}`)

// normalizeExpressions rewrites every `${{ }}` of s as `${{ <body> }}`, its body's runs of
// whitespace collapsed to one space.
func normalizeExpressions(s string) string {
	return expressionWhitespace.ReplaceAllStringFunc(s, func(m string) string {
		body := expressionWhitespace.FindStringSubmatch(m)[1]
		return "${{ " + strings.Join(strings.Fields(body), " ") + " }}"
	})
}

// runnerGlob is one compiled pattern of the control's configuration, with its source.
type runnerGlob struct {
	source string
	glob   *capdecl.Glob
}

// compileRunnerGlobs compiles patterns after normalizing their expressions, lowercased when
// fold is set (GitHub, whose runner labels ignore case). Configuration load already refused
// a pattern that does not compile, so one failing here is skipped.
func compileRunnerGlobs(patterns []string, fold bool) []runnerGlob {
	var out []runnerGlob
	for _, p := range patterns {
		p = normalizeExpressions(p)
		if fold {
			p = strings.ToLower(p)
		}
		if g, err := capdecl.CompileGlob(p); err == nil {
			out = append(out, runnerGlob{source: p, glob: g})
		}
	}
	return out
}

// runnerRule is the control's configuration, compiled.
type runnerRule struct {
	capabilities []string // nil: every job
	// authorize: authorizedRunners is configured, so a runner must satisfy one of entries,
	// even when no entry survived compiling (then nothing is authorized).
	authorize    bool
	entries      []runnerEntry
	forbidden    []runnerGlob
	forbidHosted bool
}

// runnerEntry is one authorized runner, compiled.
type runnerEntry struct {
	labels []runnerGlob
	group  *runnerGlob
}

// compileRunnerRule compiles the configuration for one provider: on GitHub (fold) the
// patterns are lowercased, since GitHub matches runner labels and groups ignoring case;
// GitLab tags are case-sensitive and kept as written.
func compileRunnerRule(c *configuration.AuthorizedRunnersControlConfig, fold bool) runnerRule {
	r := runnerRule{
		capabilities: c.ScopeCapabilities(),
		forbidden:    compileRunnerGlobs(c.ForbiddenLabels, fold),
		forbidHosted: c.ForbidGithubOrGitlabHostedRunners,
		authorize:    len(c.AuthorizedRunners) > 0,
	}
	for _, e := range c.AuthorizedRunners {
		entry := runnerEntry{labels: compileRunnerGlobs(e.Labels, fold)}
		// An entry with a pattern that does not compile is dropped whole: with the pattern
		// skipped it would ask for less than written, and a group-only entry would ask for
		// nothing and authorize every runner. Configuration load refuses such a pattern
		// already; this keeps the matcher safe on its own.
		if len(entry.labels) != len(e.Labels) {
			continue
		}
		if e.Group != "" {
			g := compileRunnerGlobs([]string{e.Group}, fold)
			if len(g) != 1 {
				continue
			}
			entry.group = &g[0]
		}
		if len(entry.labels) == 0 && entry.group == nil {
			continue
		}
		r.entries = append(r.entries, entry)
	}
	return r
}

// label is one label a runner asks for: its text as written (expressions normalized), the
// text it is matched on (lowercased on GitHub, whose labels ignore case), and the literal
// match text before its first expression and after its last (the whole text when it holds
// none).
type label struct {
	text       string
	match      string
	expression bool
	prefix     string
	suffix     string
	// digits: the label holds exactly one expression, and it is a run counter
	// (numericContexts) whose value is only ever digits.
	digits bool
	// probes: for an expression label, its match text with every expression replaced by
	// an empty value and by a value no pattern literal holds. A pattern without an
	// expression matches the label only when it matches every probe, so it never matches
	// on the expression's own text (`*corp*` and `${{ vars.CORP_RUNNER }}`).
	probes []string
	span   *regexp.Regexp
}

// expressionProbes are the values matches puts in place of a label's expressions.
var expressionProbes = []string{"", "\x00\x00"}

// numericContexts are the expressions whose value is always a run of digits: a label built
// from one (`runs-on=${{ github.run_id }}`) can never take a value a pattern needs letters
// or punctuation for.
var numericContexts = map[string]bool{
	"${{ github.run_id }}":      true,
	"${{ github.run_number }}":  true,
	"${{ github.run_attempt }}": true,
}

// newLabel reads one label; fold lowercases the text it is matched on (GitHub).
func newLabel(text string, span *regexp.Regexp, fold bool) label {
	text = normalizeExpressions(text)
	match := text
	if fold {
		match = strings.ToLower(text)
	}
	l := label{text: text, match: match, prefix: match, suffix: match, span: span}
	if locs := span.FindAllStringIndex(match, -1); len(locs) > 0 {
		l.expression = true
		l.prefix = match[:locs[0][0]]
		l.suffix = match[locs[len(locs)-1][1]:]
		l.digits = len(locs) == 1 && numericContexts[match[locs[0][0]:locs[0][1]]]
		for _, v := range expressionProbes {
			l.probes = append(l.probes, span.ReplaceAllLiteralString(match, v))
		}
	}
	return l
}

// matches reports whether g matches the label whatever its expressions are worth: a plain
// label is matched on its text, an expression label on every probe (`runs-on=*` matches
// `runs-on=${{ github.run_id }}`, `*corp*` does not match `${{ vars.CORP_RUNNER }}`). A
// pattern holding an expression is matched on the text as written, the only way to name
// that expression (a GitLab pattern holding a `$VAR` likewise).
func (l label) matches(g runnerGlob) bool {
	if !l.expression || l.span.MatchString(g.source) {
		return g.glob.Match(l.match)
	}
	for _, p := range l.probes {
		if !g.glob.Match(p) {
			return false
		}
	}
	return true
}

// couldMatch reports whether some value of the label's expressions could make g match it:
// only an expression label can, and only when the literal text around its expressions is
// compatible with the literal text that starts and ends the pattern
// (`runs-on=${{ github.run_id }}` can never become `ubuntu-latest`, `${{ matrix.os }}` can).
func (l label) couldMatch(g runnerGlob) bool {
	// A pattern holding an expression requires that expression as written: no value of
	// another expression can satisfy it.
	if !l.expression || strings.Contains(g.source, "${{") {
		return false
	}
	pre, suf, whole := literalEnds(g.source)
	if whole {
		if !strings.HasPrefix(g.source, l.prefix) || !strings.HasSuffix(g.source, l.suffix) ||
			len(g.source) < len(l.prefix)+len(l.suffix) {
			return false
		}
		return !l.digits || isDigits(g.source[len(l.prefix):len(g.source)-len(l.suffix)])
	}
	if !l.digits {
		return compatiblePrefix(l.prefix, pre) && compatibleSuffix(l.suffix, suf)
	}
	return digitsCompatible(l.prefix, l.suffix, pre) &&
		digitsCompatible(reverse(l.suffix), reverse(l.prefix), reverse(suf))
}

// digitsCompatible reports whether a label made of before, a run of digits, then after can
// start with pat (the literal start of a pattern): pat lies within before, or extends past
// it into digits and then into the start of after. The suffix side is the same check on
// reversed strings.
func digitsCompatible(before, after, pat string) bool {
	if strings.HasPrefix(before, pat) {
		return true
	}
	if !strings.HasPrefix(pat, before) {
		return false
	}
	rest := pat[len(before):]
	tail := strings.TrimLeft(rest, "0123456789")
	return tail == "" || (len(tail) < len(rest) && strings.HasPrefix(after, tail))
}

// isDigits reports whether s is a non-empty run of ASCII digits.
func isDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// reverse returns s with its bytes in reverse order (the labels and patterns compared are
// ASCII in practice; a multi-byte rune reversed bytewise only ever compares unequal).
func reverse(s string) string {
	b := []byte(s)
	for i, k := 0, len(b)-1; i < k; i, k = i+1, k-1 {
		b[i], b[k] = b[k], b[i]
	}
	return string(b)
}

// literalEnds returns the literal text a glob starts with (before its first special
// character) and ends with (after its last), and whole when it has none at all.
func literalEnds(pattern string) (prefix, suffix string, whole bool) {
	first := strings.IndexAny(pattern, `*?[\`)
	if first < 0 {
		return pattern, pattern, true
	}
	last := strings.LastIndexAny(pattern, `*?]\`)
	suffix = pattern[last+1:]
	if pattern[last] == '\\' && last+1 < len(pattern) {
		suffix = pattern[last+2:]
	}
	return pattern[:first], suffix, false
}

func compatiblePrefix(a, b string) bool { return strings.HasPrefix(a, b) || strings.HasPrefix(b, a) }
func compatibleSuffix(a, b string) bool { return strings.HasSuffix(a, b) || strings.HasSuffix(b, a) }

// runnerAsk is the runner one job (or one matrix combination of it) asks for.
type runnerAsk struct {
	labels []label
	// written: each single runs-on string the labels were split from (`team=a/pool=b`),
	// which GitHub reads as one label: an authorized or forbidden pattern may match it
	// whole as well as a segment.
	written []label
	group   *label
	matrix  map[string]string
}

// namedLabels are the labels a pattern is matched against: each label, then each string
// as written.
func (a runnerAsk) namedLabels() []label {
	if len(a.written) == 0 {
		return a.labels
	}
	return append(append([]label(nil), a.labels...), a.written...)
}

// hostedGlobs are the labels of the runners GitHub and GitLab.com operate.
var (
	githubHostedGlobs = compileRunnerGlobs([]string{"ubuntu-*", "windows-*", "macos-*"}, true)
	gitlabHostedGlobs = compileRunnerGlobs([]string{"saas-*"}, false)
)

// runnerJudge judges the runners of one pipeline under one rule.
type runnerJudge struct {
	rule     runnerRule
	provider string
	// gitlabSaaS: the analyzed GitLab instance is gitlab.com, where a job that names no tag
	// can land on a runner GitLab operates.
	gitlabSaaS bool
}

// verdict judges one runner: unauthorized when a literal label matches a forbidden label,
// the runner is certainly one GitHub or GitLab.com operates, or no authorized entry can be
// satisfied whatever its expressions hold; unknowable when the outcome depends on what an
// expression holds; ok (empty) otherwise. reason completes the message.
func (j runnerJudge) verdict(a runnerAsk) (status, reason string) {
	var unknown string
	for _, f := range j.rule.forbidden {
		for _, l := range a.namedLabels() {
			if l.matches(f) {
				return runnerUnauthorized, fmt.Sprintf("and `%s` is a forbidden label", l.text)
			}
			if unknown == "" && l.couldMatch(f) {
				unknown = fmt.Sprintf("and `%s` could hold a forbidden label", l.text)
			}
		}
	}
	if j.rule.forbidHosted {
		switch s, r := j.hosted(a); s {
		case runnerUnauthorized:
			return s, r
		case runnerUnknowable:
			if unknown == "" {
				unknown = r
			}
		}
	}
	if j.rule.authorize {
		possible := false
		for _, e := range j.rule.entries {
			switch j.satisfies(e, a) {
			case satisfied:
				return j.orUnknown(unknown)
			case maybe:
				possible = true
			}
		}
		if !possible {
			return runnerUnauthorized, "which satisfies no authorized runner"
		}
		if unknown == "" {
			unknown = "whose expressions decide whether it is an authorized runner"
		}
	}
	return j.orUnknown(unknown)
}

func (j runnerJudge) orUnknown(reason string) (string, string) {
	if reason == "" {
		return "", ""
	}
	return runnerUnknowable, reason
}

// hosted judges the hosted-runner rule. A GitHub runner group is never GitHub-hosted here
// (larger runners are not recognized, a documented limit). A runner asking for a label the
// hosted runners do not carry cannot land on one.
func (j runnerJudge) hosted(a runnerAsk) (status, reason string) {
	globs, who := githubHostedGlobs, "a GitHub-hosted runner"
	if j.provider == configuration.ProviderGitLab {
		if !j.gitlabSaaS {
			return "", ""
		}
		globs, who = gitlabHostedGlobs, "a GitLab.com hosted runner"
		if len(a.labels) == 0 {
			return runnerUnauthorized, "which " + who + " can pick up"
		}
	}
	if a.group != nil || len(a.labels) == 0 {
		return "", ""
	}
	maybeHosted := false
	for _, l := range a.labels {
		if anyMatch(globs, l.matches) {
			continue
		}
		if !anyMatch(globs, l.couldMatch) {
			return "", ""
		}
		maybeHosted = true
	}
	if maybeHosted {
		return runnerUnknowable, "which " + who + " could pick up depending on its expressions"
	}
	return runnerUnauthorized, "which " + who + " can pick up"
}

func anyMatch(globs []runnerGlob, match func(runnerGlob) bool) bool {
	for _, g := range globs {
		if match(g) {
			return true
		}
	}
	return false
}

// The three answers to "does this runner satisfy this entry".
const (
	unsatisfied = iota
	maybe
	satisfied
)

// satisfies answers whether a satisfies e: every label pattern matches a label it asks for,
// and the group pattern its group. A pattern only an expression label could match makes
// the answer maybe. A group entry is never satisfied on GitLab, which has no runner group.
func (j runnerJudge) satisfies(e runnerEntry, a runnerAsk) int {
	answer := satisfied
	lower := func(to int) {
		if to < answer {
			answer = to
		}
	}
	if e.group != nil {
		switch {
		case a.group == nil:
			return unsatisfied
		case a.group.matches(*e.group):
		case a.group.couldMatch(*e.group):
			lower(maybe)
		default:
			return unsatisfied
		}
	}
	for _, g := range e.labels {
		best := unsatisfied
		for _, l := range a.namedLabels() {
			if l.matches(g) {
				best = satisfied
				break
			}
			if l.couldMatch(g) {
				best = maybe
			}
		}
		if best == unsatisfied {
			return unsatisfied
		}
		lower(best)
	}
	return answer
}

// runnerAsks returns the runners a job asks for: one per matrix combination when its
// runs-on (GitHub) or tags (GitLab parallel:matrix) read matrix values, else one. ok is
// false for a job that runs on no runner of its own: a GitHub job calling a reusable
// workflow (the called jobs are judged) or a GitLab trigger job (it starts a downstream
// pipeline, whose jobs are judged where that pipeline is scanned).
func runnerAsks(job ir.Job, provider string) (asks []runnerAsk, ok bool) {
	if provider == configuration.ProviderGitLab {
		if slices.Contains(job.Keywords, "trigger") {
			return nil, false
		}
		if len(job.RunnerMatrix) > 0 {
			for _, c := range job.RunnerMatrix {
				a := runnerAsk{matrix: c.Matrix}
				for _, l := range c.Labels {
					a.labels = append(a.labels, newLabel(l.Label, glVariableSpan, false))
				}
				asks = append(asks, a)
			}
			return asks, true
		}
		var a runnerAsk
		for _, t := range job.Tags {
			a.labels = append(a.labels, newLabel(t, glVariableSpan, false))
		}
		return []runnerAsk{a}, true
	}
	if job.ReusableWorkflowUses != "" {
		return nil, false
	}
	if len(job.RunnerMatrix) > 0 {
		for _, c := range job.RunnerMatrix {
			asks = append(asks, githubAsk(c.Labels, c.Group, c.Matrix))
		}
		return asks, true
	}
	if len(job.RunnerLabels) == 0 && job.RunnerGroup == "" {
		return nil, false
	}
	return []runnerAsk{githubAsk(job.RunnerLabels, job.RunnerGroup, nil)}, true
}

func githubAsk(labels []ir.RunnerLabel, group string, matrix map[string]string) runnerAsk {
	a := runnerAsk{matrix: matrix}
	written := map[string]bool{}
	for _, l := range labels {
		a.labels = append(a.labels, newLabel(l.Label, ghExpressionSpan, true))
		if l.Written != "" && !written[l.Written] {
			written[l.Written] = true
			a.written = append(a.written, newLabel(l.Written, ghExpressionSpan, true))
		}
	}
	if group != "" {
		g := newLabel(group, ghExpressionSpan, true)
		a.group = &g
	}
	return a
}

// inScope reports whether the rule applies to job, and the capability that puts it in
// scope (empty when the rule applies to every job).
func (r runnerRule) inScope(job ir.Job) (ir.Capability, bool) {
	if r.capabilities == nil {
		return ir.Capability{}, true
	}
	for _, c := range job.Capabilities {
		for _, name := range r.capabilities {
			if c.Name == name {
				return c, true
			}
		}
	}
	return ir.Capability{}, false
}

// runnerVerdicts judges every job of pipeline the rule applies to and returns the verdicts
// of those that do not pass, sorted by job then runner. Hidden GitLab jobs (a dot-prefixed
// name) never run on their own and are skipped.
func runnerVerdicts(c *configuration.AuthorizedRunnersControlConfig, pipeline *ir.NormalizedPipeline, provider, gitlabURL string) []runnerVerdict {
	if pipeline == nil || !c.IsEnabled() || !c.HasRule() {
		return nil
	}
	judge := runnerJudge{
		rule:       compileRunnerRule(c, provider == configuration.ProviderGitHub),
		provider:   provider,
		gitlabSaaS: isGitlabSaaS(gitlabURL),
	}
	var out []runnerVerdict
	for _, job := range pipeline.Jobs {
		if strings.HasPrefix(job.Name, ".") {
			continue
		}
		capab, ok := judge.rule.inScope(job)
		if !ok {
			continue
		}
		asks, ok := runnerAsks(job, provider)
		if !ok {
			continue
		}
		for _, a := range asks {
			status, reason := judge.verdict(a)
			if status == "" {
				continue
			}
			out = append(out, runnerVerdict{
				Status:  status,
				Job:     job.Name,
				File:    job.OriginFile,
				Line:    job.OriginLine,
				Runner:  runnerText(a),
				Message: runnerMessage(job.Name, capab, a, reason),
			})
		}
	}
	sort.SliceStable(out, func(i, k int) bool {
		if out[i].Job != out[k].Job {
			return out[i].Job < out[k].Job
		}
		return out[i].Runner < out[k].Runner
	})
	return out
}

// runnerText is the runner as one identity string: its labels, then its group.
func runnerText(a runnerAsk) string {
	parts := make([]string, 0, len(a.labels)+1)
	for _, l := range a.labels {
		parts = append(parts, l.text)
	}
	if a.group != nil {
		parts = append(parts, "group="+a.group.text)
	}
	return strings.Join(parts, ",")
}

// runnerMessage renders a verdict's message: the job, what puts it in scope, the runner it
// asks for (and the matrix combination), then reason.
func runnerMessage(job string, capab ir.Capability, a runnerAsk, reason string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Job `%s`", job)
	if capab.Name != "" {
		fmt.Fprintf(&b, " has the capability `%s` (`%s`) and", capab.Name, capab.Tool)
	}
	if len(a.matrix) > 0 {
		keys := make([]string, 0, len(a.matrix))
		for k := range a.matrix {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		pairs := make([]string, len(keys))
		for i, k := range keys {
			pairs[i] = "`" + k + "=" + a.matrix[k] + "`"
		}
		fmt.Fprintf(&b, " in the matrix combination %s", strings.Join(pairs, ", "))
	}
	b.WriteString(" asks for ")
	b.WriteString(runnerPhrase(a))
	b.WriteString(" ")
	b.WriteString(reason)
	b.WriteString(".")
	return b.String()
}

// runnerPhrase names the runner a job asks for.
func runnerPhrase(a runnerAsk) string {
	quoted := make([]string, len(a.labels))
	for i, l := range a.labels {
		quoted[i] = "`" + l.text + "`"
	}
	switch {
	case len(a.labels) == 0 && a.group == nil:
		return "no runner tag,"
	case a.group != nil && len(a.labels) > 0:
		return fmt.Sprintf("the runner group `%s` with the labels %s,", a.group.text, strings.Join(quoted, ", "))
	case a.group != nil:
		return fmt.Sprintf("the runner group `%s`,", a.group.text)
	case len(quoted) == 1:
		return "the runner label " + quoted[0] + ","
	}
	return "the runner labels " + strings.Join(quoted, ", ") + ","
}

// AuthorizedRunnersEngineConfig is the rule's input for jobsMustRunOnAuthorizedRunners
// (input.config.jobsMustRunOnAuthorizedRunners): the verdicts of the runners that do not
// pass, computed in Go. The patterns use the capability glob dialect, where `$`, `{` and
// `}` are literal, and Rego's glob.match reads `{a,b}` as an alternation, so
// `runs-on=${{ github.run_id }}` would not even match itself there. The jobs' capabilities
// must be set already (capability.Annotate).
func AuthorizedRunnersEngineConfig(c *configuration.AuthorizedRunnersControlConfig, pipeline *ir.NormalizedPipeline, provider, gitlabURL string) map[string]any {
	verdicts := runnerVerdicts(c, pipeline, provider, gitlabURL)
	entries := make([]any, 0, len(verdicts))
	for _, v := range verdicts {
		entries = append(entries, map[string]any{
			"status": v.Status, "job": v.Job, "file": v.File, "line": v.Line,
			"runner": v.Runner, "message": v.Message,
		})
	}
	return map[string]any{"verdicts": entries}
}

// addRunnerVerdicts adds AuthorizedRunnersEngineConfig to the rules' config when the
// control is on.
func addRunnerVerdicts(cfg map[string]any, controls *configuration.ControlsConfig, pipeline *ir.NormalizedPipeline, provider, gitlabURL string) map[string]any {
	if controls == nil || !controls.JobsMustRunOnAuthorizedRunners.IsEnabled() {
		return cfg
	}
	if cfg == nil {
		cfg = map[string]any{}
	}
	cfg[controlAuthorizedRunners] = AuthorizedRunnersEngineConfig(controls.JobsMustRunOnAuthorizedRunners, pipeline, provider, gitlabURL)
	return cfg
}
