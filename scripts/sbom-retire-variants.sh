#!/usr/bin/env bash
# sbom-retire-variants.sh — deactivate TYPO3 core variants a ref no longer produces.
#
#   sbom-retire-variants.sh --project-name <name> --base <version> --keep "<v1> <v2> …"
#                           [--date YYYY-MM-DD] [--dry-run]
#
# Requires: DTRACK_API_URL, DTRACK_API_KEY (API key needs VIEW_PORTFOLIO and
# PORTFOLIO_MANAGEMENT_UPDATE). The tag `discontinued` must exist.
#
# A lockless extension gets one BOM per supported TYPO3 core, uploaded as "<base>+typo3-<major>"
# (e.g. main+typo3-13). When the ref drops a core — main moving from "^12.4 || ^13.4" to
# "^13.4 || ^14.3" — the variant for the dropped core is simply no longer uploaded, but stays
# active in Dependency-Track with its last, ever older state.
#
# Rule: after a successful upload of <base>, every ACTIVE version of the project that is <base>
# itself or "<base>+<anything>" and is not in --keep (the versions just uploaded) is deactivated,
# tagged `discontinued` and gets a note in its description. Other bases are never touched.
#
# Idempotent. Exits 1 if any update failed, after trying all.
set -euo pipefail

PNAME=""; BASE=""; KEEP=""; DRY=0; TODAY="$(date -u +%F)"
while [ $# -gt 0 ]; do
  case "$1" in
    --project-name) PNAME="$2"; shift 2;;
    --base) BASE="$2"; shift 2;;
    --keep) KEEP="$2"; shift 2;;
    --date) TODAY="$2"; shift 2;;
    --dry-run) DRY=1; shift;;
    *) echo "unknown arg: $1" >&2; exit 2;;
  esac
done
[ -n "$PNAME" ] && [ -n "$BASE" ] && [ -n "$KEEP" ] || { echo "usage: see header" >&2; exit 2; }
: "${DTRACK_API_URL:?DTRACK_API_URL is not set}"
: "${DTRACK_API_KEY:?DTRACK_API_KEY is not set}"

API="${DTRACK_API_URL%/}/api/v1"
H=(-H "X-Api-Key: ${DTRACK_API_KEY}")
log() { printf '[retire] %s\n' "$*" >&2; }

keep_json="$(printf '%s\n' $KEEP | jq -R . | jq -sc .)"
stale="$(curl --fail-with-body -sS -G "${H[@]}" "${API}/project" \
           --data-urlencode "name=${PNAME}" --data-urlencode "excludeInactive=true" \
           --data-urlencode "pageSize=1000" \
         | jq -r --arg n "$PNAME" --arg b "$BASE" --argjson keep "$keep_json" '
             .[] | select(.name == $n and .active == true)
                 | select(.version == $b or (.version | startswith($b + "+")))
                 | select(.version as $v | $keep | index($v) | not)
                 | [.uuid, .version, (.description // "")] | @tsv')"

failed=0; changed=0
while IFS=$'\t' read -r uuid version desc; do
  [ -n "$uuid" ] || continue
  note="Discontinued ${TODAY}: ${BASE} no longer builds this variant (now: ${KEEP}); no longer monitored."
  if [ "$DRY" = 1 ]; then
    log "would deactivate $PNAME $version"; changed=$((changed + 1)); continue
  fi
  body="$(jq -nc --arg d "${desc:+$desc
}$note" '{active: false, description: $d}')"
  if curl --fail-with-body -sS -o /dev/null -X PATCH "${H[@]}" -H 'Content-Type: application/json' \
          "${API}/project/${uuid}" --data "$body" \
     && curl --fail-with-body -sS -o /dev/null -X POST "${H[@]}" -H 'Content-Type: application/json' \
          "${API}/tag/discontinued/project" --data "[\"${uuid}\"]"; then
    log "deactivated $PNAME $version (no longer built by $BASE)"; changed=$((changed + 1))
  else
    log "FAILED to deactivate $PNAME $version"; failed=1
  fi
done <<<"$stale"

log "$PNAME $BASE: $changed variant(s) $([ "$DRY" = 1 ] && echo 'would be' || echo 'were') retired"
exit "$failed"
