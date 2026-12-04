#!/usr/bin/env bash
# Print the Discord webhook payload (JSON, on stdout) announcing one release.
#
# The message is one embed: the version as its title, linking to the GitHub
# Release; the release notes as its description; a footer with the
# repository. Under it, two link buttons: the compare view (Changelog) and
# the Docker Hub tag. A link button opens a URL and sends no interaction, the
# only kind of component Discord lets a channel webhook carry, and only when
# the request sets ?with_components=true (release.yml does).
# The notes are the top section of CHANGELOG.md as the release job
# extracts it (new_release_notes): its "## [X.Y.Z](compare-url) (date)"
# heading supplies the compare link and is dropped from the body, since the
# title already names the version; "### section" headings and "* " bullets
# are kept, as Discord renders both.
#
# Safety of the content:
#   - the notes carry arbitrary commit text, so they only ever reach the JSON
#     through jq --arg: nothing is interpolated into the document by hand;
#   - allowed_mentions is explicit: commit text cannot ping @everyone, @here,
#     a user or a role. Only the role given in DISCORD_RELEASE_ROLE_ID is
#     mentioned, and only when it is set;
#   - the description is cut on a line boundary to fit Discord's 4096
#     character limit, and says so when it is.
#
# The webhook's own name and avatar (set on the webhook in Discord) are not
# overridden here, so the channel side decides how the sender looks.
#
# To see a post before a release, with a throwaway webhook in WEBHOOK_URL:
#   awk '/^## \[/{n++} n==1' CHANGELOG.md > /tmp/notes.md
#   bash scripts/release-discord-payload.sh 0.7.24 /tmp/notes.md > /tmp/payload.json
#   curl --fail-with-body -H 'Content-Type: application/json' --data @/tmp/payload.json \
#     "${WEBHOOK_URL}?wait=true&with_components=true"
#
# Usage: release-discord-payload.sh <version> <notes-file>   version without a leading v
# Env:   DISCORD_RELEASE_ROLE_ID  Discord role id to mention, digits (optional)
#        CLI_URL                  GitHub repository (default https://github.com/getplumber/plumber)
#        DOCKER_IMAGE             Docker Hub image (default getplumber/plumber)
set -euo pipefail
# Count bytes everywhere (bash ${#...} and awk length alike): a byte count is
# never below Discord's character count, so the limit below holds whatever
# the runner's locale is.
export LC_ALL=C

ver="${1:?version required (e.g. 0.7.24, no leading v)}"
notes_file="${2:?notes file required}"
role_id="${DISCORD_RELEASE_ROLE_ID:-}"
cli_url="${CLI_URL:-https://github.com/getplumber/plumber}"
image="${DOCKER_IMAGE:-getplumber/plumber}"

[[ "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || { echo "invalid version: '${ver}'" >&2; exit 1; }
[[ "$cli_url" =~ ^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo "invalid CLI_URL: '${cli_url}'" >&2; exit 1; }
[[ "$image" =~ ^[a-z0-9._-]+/[a-z0-9._-]+$ ]] || { echo "invalid DOCKER_IMAGE: '${image}'" >&2; exit 1; }
if [ -n "$role_id" ] && ! [[ "$role_id" =~ ^[0-9]+$ ]]; then
  echo "invalid DISCORD_RELEASE_ROLE_ID: '${role_id}' (digits expected)" >&2; exit 1
fi
[ -f "$notes_file" ] || { echo "notes file not found: '${notes_file}'" >&2; exit 1; }

tag="v${ver}"
repo="${cli_url#https://github.com/}"
release_url="${cli_url}/releases/tag/${tag}"

# The compare link, from the changelog heading. Anything else than a compare
# view of this repository (a hand-written notes file, an older format) falls
# back to the release page.
compare_url="$(sed -nE '/^## \[/{s/^## \[[^]]*\]\(([^)]+)\).*$/\1/p;q;}' "$notes_file")"
if [[ "$compare_url" != "${cli_url}/compare/"* ]]; then compare_url="$release_url"; fi

# The body: no version heading, "- " bullets, one blank line at most between
# two lines, none at the start or the end.
body="$(awk '
  /^## / { next }
  { sub(/^\* /, "- ") }
  /^[[:space:]]*$/ { blank = 1; next }
  { if (blank && n) print ""; blank = 0; n++; print }
' "$notes_file")"

docker_url="https://hub.docker.com/r/${image}/tags?name=${ver}"
cut_text=$'\n\n'"_The notes are cut here: the full list is in the changelog._"
max=4096
budget=$(( max - ${#cut_text} ))
if [ "${#body}" -gt "$budget" ]; then
  body="$(printf '%s\n' "$body" | awk -v b="$budget" '
    { if (len + length($0) + 1 > b) exit; print; len += length($0) + 1 }
  ')"
  body="${body}${cut_text}"
fi
description="$body"

content=""
if [ -n "$role_id" ]; then content="<@&${role_id}> ${tag}"; fi

jq -n \
  --arg content "$content" \
  --arg role "$role_id" \
  --arg title "$tag" \
  --arg url "$release_url" \
  --arg description "$description" \
  --arg compare_url "$compare_url" \
  --arg docker_url "$docker_url" \
  --arg footer "$repo" \
  --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  '{
    allowed_mentions: { parse: [], roles: (if $role == "" then [] else [$role] end) },
    embeds: [{
      title: $title,
      url: $url,
      description: $description,
      color: 3447003,
      footer: { text: $footer },
      timestamp: $timestamp
    }],
    components: [{
      type: 1,
      components: [
        { type: 2, style: 5, label: "Changelog", url: $compare_url },
        { type: 2, style: 5, label: "Docker Hub", url: $docker_url }
      ]
    }]
  } + (if $content == "" then {} else { content: $content } end)'
