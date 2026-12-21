#!/usr/bin/env bash
# sbom-supersede.sh — keep only the latest release of each major version active in Dependency-Track.
#
#   sbom-supersede.sh --project-name <name> [--date YYYY-MM-DD] [--dry-run]
#
# Requires: DTRACK_API_URL, DTRACK_API_KEY (API key needs VIEW_PORTFOLIO and
# PORTFOLIO_MANAGEMENT_UPDATE). The tag `superseded` must exist; creating a tag needs
# TAG_MANAGEMENT, which the upload key deliberately does not have.
#
# Rule: among the ACTIVE versions of the project that are release tags ("1.2.3", "v1.2.3",
# "1.2.3-beta1", each optionally with a "+<variant>" suffix such as "+typo3-13"), group by major
# version and keep the highest release of each major — in all of its variants. Every other release
# of that major is deactivated, tagged `superseded` and gets a note in its description naming the
# release that replaced it.
#
# Untouched by design:
#  * branch versions (main, master, 5, 5.x, main+typo3-13 …) — whether a branch is still maintained
#    is decided by people, not derived from tags;
#  * inactive versions — they are already out of the monitoring;
#  * majors as a whole — an old major keeps its latest release active until it is retired by hand.
#
# A 0.x line counts as one major, like any other: a new minor replaces the previous minor.
# Pre-releases sort below their release (1.0.0-beta1 < 1.0.0).
#
# A rescan uploads into a superseded release again; the upload keeps it inactive and keeps the
# description, but replaces its tags. Inactive versions carrying the note therefore get the tag
# `superseded` back.
#
# Idempotent: running it again changes nothing. Exits 1 if any update failed, after trying all.
set -euo pipefail

PNAME=""; DRY=0; TODAY="$(date -u +%F)"
while [ $# -gt 0 ]; do
  case "$1" in
    --project-name) PNAME="$2"; shift 2;;
    --date) TODAY="$2"; shift 2;;
    --dry-run) DRY=1; shift;;
    *) echo "unknown arg: $1" >&2; exit 2;;
  esac
done
[ -n "$PNAME" ] || { echo "usage: see header" >&2; exit 2; }
: "${DTRACK_API_URL:?DTRACK_API_URL is not set}"
: "${DTRACK_API_KEY:?DTRACK_API_KEY is not set}"

API="${DTRACK_API_URL%/}/api/v1"
H=(-H "X-Api-Key: ${DTRACK_API_KEY}")
log() { printf '[supersede] %s\n' "$*" >&2; }

# ---- all versions of exactly this project name ------------------------------------
# The name filter of /project is not guaranteed to be an exact match, so filter again.
all="$(curl --fail-with-body -sS -G "${H[@]}" "${API}/project" \
         --data-urlencode "name=${PNAME}" --data-urlencode "excludeInactive=false" \
         --data-urlencode "pageSize=1000" \
       | jq -c --arg n "$PNAME" '[.[] | select(.name == $n)
                                  | {uuid, version, active, description, tags: [.tags[]?.name]}]')"
versions="$(jq -c '[.[] | select(.active == true)]' <<<"$all")"

failed=0; changed=0
tag_superseded() { # tag_superseded <uuid>
  curl --fail-with-body -sS -o /dev/null -X POST "${H[@]}" -H 'Content-Type: application/json' \
       "${API}/tag/superseded/project" --data "[\"$1\"]"
}

# ---- re-tag superseded releases whose tag a rescan upload replaced ------------------
while IFS=$'\t' read -r uuid version; do
  [ -n "$uuid" ] || continue
  if [ "$DRY" = 1 ]; then log "would re-tag $PNAME $version as superseded"; continue; fi
  if tag_superseded "$uuid"; then log "re-tagged $PNAME $version as superseded"
  else log "FAILED to re-tag $PNAME $version"; failed=1; fi
done < <(jq -r '.[] | select(.active == false and ((.description // "") | contains("Superseded "))
                             and (.tags | index("superseded") | not)) | [.uuid, .version] | @tsv' <<<"$all")

# ---- release versions with major and sort key --------------------------------------
# key: release without the leading v; the first "-" becomes "~", which GNU `sort -V` orders before
# the end of the string, so a pre-release sorts below its release.
releases="$(jq -r '.[] | .version as $v | ($v | sub("\\+.*$"; "") | sub("^v"; "")) as $r
                  | select($r | test("^[0-9]+\\.[0-9]+\\.[0-9]+([-.][0-9A-Za-z.-]+)?$"))
                  | [.uuid, $v, $r, ($r | split(".")[0]), ($r | sub("-"; "~"))] | @tsv' <<<"$versions")"
if [ -z "$releases" ]; then
  log "$PNAME: no active release versions"
  exit "$failed"
fi

for major in $(cut -f4 <<<"$releases" | sort -un); do
  in_major="$(awk -F'\t' -v m="$major" '$4 == m' <<<"$releases")"
  newest_key="$(cut -f5 <<<"$in_major" | sort -V | tail -1)"
  newest="$(awk -F'\t' -v k="$newest_key" '$5 == k { print $3; exit }' <<<"$in_major")"
  while IFS=$'\t' read -r uuid version release _ key; do
    [ "$key" = "$newest_key" ] && continue
    note="Superseded ${TODAY} by release ${newest} of the same major version; no longer monitored."
    if [ "$DRY" = 1 ]; then
      log "would deactivate $PNAME $version (superseded by $newest)"
      changed=$((changed + 1)); continue
    fi
    desc="$(jq -r --arg u "$uuid" '.[] | select(.uuid == $u) | .description // ""' <<<"$versions")"
    body="$(jq -nc --arg d "${desc:+$desc
}$note" '{active: false, description: $d}')"
    if curl --fail-with-body -sS -o /dev/null -X PATCH "${H[@]}" -H 'Content-Type: application/json' \
            "${API}/project/${uuid}" --data "$body" \
       && tag_superseded "$uuid"; then
      log "deactivated $PNAME $version (superseded by $newest)"
      changed=$((changed + 1))
    else
      log "FAILED to deactivate $PNAME $version"
      failed=1
    fi
  done <<<"$in_major"
done

log "$PNAME: $changed version(s) $([ "$DRY" = 1 ] && echo 'would be' || echo 'were') superseded"
exit "$failed"
