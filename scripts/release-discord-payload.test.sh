#!/usr/bin/env bash
# Unit tests for release-discord-payload.sh.
# Run: bash scripts/release-discord-payload.test.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
script="$here/release-discord-payload.sh"
fails=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Same shape as the top section of CHANGELOG.md, as the release job extracts it.
cat > "$tmp/notes.md" <<'NOTES'
## [0.7.24](https://github.com/getplumber/plumber/compare/v0.7.23...v0.7.24) (2026-11-28)


### ✨ Features

* **github:** send fewer GitHub requests ([53c5406](https://github.com/getplumber/plumber/commit/53c5406)), closes [#649](https://github.com/getplumber/plumber/issues/649)


### 🐛 Bug Fixes

* **platform:** a "quoted" subject with @everyone and <@&1> and a \ backslash ([8a10aea](https://github.com/getplumber/plumber/commit/8a10aea))

NOTES

# jq_is <name> <payload> <jq filter> <expected raw output>
jq_is() {
  local got
  got="$(printf '%s' "$2" | jq -r "$3")"
  if [ "$got" = "$4" ]; then echo "ok: $1"; else echo "FAIL: $1 (got: $got; want: $4)"; fails=$((fails+1)); fi
}
# fails_with <name> <needle> <args...>: the script exits non-zero and says why.
fails_with() {
  local name="$1" needle="$2"; shift 2
  local out rc
  set +e; out="$(bash "$script" "$@" 2>&1)"; rc=$?; set -e
  if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -qF -- "$needle"; then echo "ok: $name"; else echo "FAIL: $name (rc=$rc out=$out)"; fails=$((fails+1)); fi
}

out="$(bash "$script" 0.7.24 "$tmp/notes.md")"
if printf '%s' "$out" | jq -e . >/dev/null; then echo "ok: valid JSON"; else echo "FAIL: valid JSON"; fails=$((fails+1)); fi
jq_is "title is the tag" "$out" '.embeds[0].title' "v0.7.24"
jq_is "title links to the release" "$out" '.embeds[0].url' "https://github.com/getplumber/plumber/releases/tag/v0.7.24"
jq_is "footer names the repository" "$out" '.embeds[0].footer.text' "getplumber/plumber"
jq_is "one embed" "$out" '.embeds | length' "1"
jq_is "no content without a role" "$out" 'has("content")' "false"
jq_is "nothing is parsed for mentions" "$out" '.allowed_mentions.parse | length' "0"
jq_is "no role mentioned by default" "$out" '.allowed_mentions.roles | length' "0"
desc="$(printf '%s' "$out" | jq -r '.embeds[0].description')"
if ! printf '%s\n' "$desc" | grep -qF '## [0.7.24]'; then echo "ok: version heading dropped"; else echo "FAIL: version heading dropped"; fails=$((fails+1)); fi
if [ "$(printf '%s\n' "$desc" | head -1)" = "### ✨ Features" ]; then echo "ok: body starts at the first section"; else echo "FAIL: body starts at the first section"; fails=$((fails+1)); fi
if printf '%s\n' "$desc" | grep -qF -- '- **github:** send fewer GitHub requests ([53c5406](https://github.com/getplumber/plumber/commit/53c5406))'; then echo "ok: bullets use - and keep their links"; else echo "FAIL: bullets use - and keep their links"; fails=$((fails+1)); fi
if printf '%s\n' "$desc" | grep -qF 'a "quoted" subject with @everyone and <@&1> and a \ backslash'; then echo "ok: commit text survives JSON encoding verbatim"; else echo "FAIL: commit text survives JSON encoding verbatim"; fails=$((fails+1)); fi
jq_is "one action row" "$out" '.components | length' "1"
jq_is "two link buttons" "$out" '[.components[0].components[] | select(.type == 2 and .style == 5)] | length' "2"
jq_is "Changelog button from the heading" "$out" '.components[0].components[0] | "\(.label) \(.url)"' "Changelog https://github.com/getplumber/plumber/compare/v0.7.23...v0.7.24"
jq_is "Docker Hub button" "$out" '.components[0].components[1] | "\(.label) \(.url)"' "Docker Hub https://hub.docker.com/r/getplumber/plumber/tags?name=0.7.24"
jq_is "buttons carry no custom_id" "$out" '[.components[0].components[] | has("custom_id")] | any' "false"
if [ "$(printf '%s\n' "$desc" | awk 'prev == "" && $0 == "" {c++} {prev = $0} END {print c+0}')" = 0 ]; then echo "ok: blank lines collapsed"; else echo "FAIL: blank lines collapsed"; fails=$((fails+1)); fi
if [ "$(printf '%s\n' "$desc" | tail -1)" = "- **platform:** a \"quoted\" subject with @everyone and <@&1> and a \\ backslash ([8a10aea](https://github.com/getplumber/plumber/commit/8a10aea))" ]; then echo "ok: description ends with the last entry"; else echo "FAIL: description ends with the last entry (got: $(printf '%s\n' "$desc" | tail -1))"; fails=$((fails+1)); fi

# A role: mentioned in the content, allowed explicitly, and nothing else.
out="$(DISCORD_RELEASE_ROLE_ID=123456789012345678 bash "$script" 0.7.24 "$tmp/notes.md")"
jq_is "role pinged in the content" "$out" '.content' "<@&123456789012345678> v0.7.24"
jq_is "role allowed" "$out" '.allowed_mentions.roles | join(",")' "123456789012345678"
jq_is "parse stays empty with a role" "$out" '.allowed_mentions.parse | length' "0"

# Notes without a changelog heading: the compare link falls back to the release.
printf '### Changes\n\n* one\n' > "$tmp/plain.md"
out="$(bash "$script" 1.2.3 "$tmp/plain.md")"
jq_is "Changelog button falls back to the release" "$out" '.components[0].components[0].url' "https://github.com/getplumber/plumber/releases/tag/v1.2.3"

# A compare link to another host is not trusted.
printf '## [1.2.3](https://evil.example/compare/a...b) (2026-01-01)\n\n* one\n' > "$tmp/foreign.md"
out="$(bash "$script" 1.2.3 "$tmp/foreign.md")"
if printf '%s' "$out" | grep -qF 'evil.example'; then echo "FAIL: foreign compare link rejected"; fails=$((fails+1)); else echo "ok: foreign compare link rejected"; fi

# URL overrides.
out="$(CLI_URL=https://github.com/example/lab DOCKER_IMAGE=example/lab bash "$script" 1.2.3 "$tmp/plain.md")"
jq_is "CLI_URL override" "$out" '.embeds[0].url' "https://github.com/example/lab/releases/tag/v1.2.3"
jq_is "CLI_URL footer" "$out" '.embeds[0].footer.text' "example/lab"
jq_is "DOCKER_IMAGE override" "$out" '.components[0].components[1].url' "https://hub.docker.com/r/example/lab/tags?name=1.2.3"

# Long notes: cut on a line boundary, under the 4096 limit, and said so.
{
  echo '## [9.9.9](https://github.com/getplumber/plumber/compare/v9.9.8...v9.9.9) (2026-01-01)'
  echo; echo '### 🐛 Bug Fixes'; echo
  for i in $(seq 1 200); do echo "* **scope:** fix number ${i} with a long enough subject to fill the embed ([abcdef${i}](https://github.com/getplumber/plumber/commit/abcdef${i}))"; done
} > "$tmp/long.md"
out="$(bash "$script" 9.9.9 "$tmp/long.md")"
desc="$(printf '%s' "$out" | jq -r '.embeds[0].description')"
len="$(printf '%s' "$desc" | LC_ALL=C wc -c | tr -d ' ')"
if [ "$len" -le 4096 ]; then echo "ok: long description under 4096 ($len)"; else echo "FAIL: long description under 4096 ($len)"; fails=$((fails+1)); fi
if printf '%s\n' "$desc" | grep -qF 'The notes are cut here'; then echo "ok: cut announced"; else echo "FAIL: cut announced"; fails=$((fails+1)); fi
if printf '%s\n' "$desc" | grep -qF -- '- **scope:** fix number 1 '; then echo "ok: first entries kept"; else echo "FAIL: first entries kept"; fails=$((fails+1)); fi
if printf '%s\n' "$desc" | grep -E '^- ' | grep -qvE '\)\)$'; then echo "FAIL: no bullet cut mid-line"; fails=$((fails+1)); else echo "ok: no bullet cut mid-line"; fi
if [ "$(printf '%s\n' "$desc" | tail -1)" = "_The notes are cut here: the full list is in the changelog._" ]; then echo "ok: cut notice closes the description"; else echo "FAIL: cut notice closes the description"; fails=$((fails+1)); fi
out="$(bash "$script" 0.7.24 "$tmp/notes.md")"
if printf '%s' "$out" | jq -r '.embeds[0].description' | grep -qF 'The notes are cut here'; then echo "FAIL: short notes not cut"; fails=$((fails+1)); else echo "ok: short notes not cut"; fi

# Bad input: fail with a diagnostic.
fails_with "version with a leading v rejected" "invalid version" v0.7.24 "$tmp/notes.md"
fails_with "missing notes file rejected" "notes file not found" 0.7.24 "$tmp/absent.md"
set +e; out="$(DISCORD_RELEASE_ROLE_ID='@everyone' bash "$script" 0.7.24 "$tmp/notes.md" 2>&1)"; rc=$?; set -e
if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -qF 'invalid DISCORD_RELEASE_ROLE_ID'; then echo "ok: non-numeric role rejected"; else echo "FAIL: non-numeric role rejected (rc=$rc out=$out)"; fails=$((fails+1)); fi
set +e; out="$(CLI_URL=https://evil.example/x/y bash "$script" 0.7.24 "$tmp/notes.md" 2>&1)"; rc=$?; set -e
if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -qF 'invalid CLI_URL'; then echo "ok: non-GitHub CLI_URL rejected"; else echo "FAIL: non-GitHub CLI_URL rejected (rc=$rc out=$out)"; fails=$((fails+1)); fi

if [ "$fails" -ne 0 ]; then echo "$fails test(s) failed"; exit 1; fi
echo "all tests passed"
