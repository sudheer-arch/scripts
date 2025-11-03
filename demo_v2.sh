#!/usr/bin/env bash
# fw_agent_ai.sh — FortiGate ⇄ LiteMaaS agent with AI‑suggested actions (approval‑gated)
#
# Purpose
# - Read FortiGate IPSec tunnel telemetry (read‑only)
# - Send JSON to LiteMaaS AI for human‑readable summary
# - Ask AI to PROPOSE safe actions (JSON) when tunnels are down
# - ALWAYS prompt for explicit approval before any action
#
# Requirements: bash/sh, curl, jq
# Required env: FW_HOST, FW_TOKEN, LMAAS_URL, LMAAS_KEY, MODEL
# Optional env:
#   APPROVAL_MODE=ask|auto|deny   (default: ask)
#   APPROVAL_TIMEOUT=30            (seconds)
#   DRY_RUN=0|1                    (1 = show but don't POST)
#   ACTION_URL=https://<fw>/api/v2/trigger/notify  (demo endpoint)
#   ALLOW_NONDEMO=0|1              (allow non‑default ACTION_URL)
#   GOAL (arg $1) defaults to VPN tunnel summary; ignored by endpoint lock
#

export FW_HOST="<FW HOST>"
export FW_TOKEN="<FW Token>"
export LMAAS_URL="https://litellm-litemaas.apps.prod.rhoai.rh-aiservices-bu.com/v1/chat/completions"
export LMAAS_KEY="<API KEY>"

set -euo pipefail

need() { command -v "$1" >/dev/null 2>&1 || { echo "Missing dependency: $1" >&2; exit 3; }; }
need curl; need jq

log()  { printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"; }
warn() { printf '%s [WARN] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >&2; }
err()  { printf '%s [ERROR] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >&2; }

: "${FW_HOST:?set FW_HOST (e.g. https://fw.example.com:4443)}"
: "${FW_TOKEN:?set FW_TOKEN (FortiGate API token)}"
: "${LMAAS_URL:?set LMAAS_URL (LiteMaaS inference endpoint)}"
: "${LMAAS_KEY:?set LMAAS_KEY (LiteMaaS bearer)}"
: "${MODEL:?set MODEL (e.g. gpt-4o-mini)}"

GOAL=${1:-"Show IPSec tunnel states and summarize in plain English."}
APPROVAL_MODE=${APPROVAL_MODE:-ask}
APPROVAL_TIMEOUT=${APPROVAL_TIMEOUT:-30}
DRY_RUN=${DRY_RUN:-0}
ACTION_URL_DEFAULT="$FW_HOST/api/v2/trigger/notify"
ACTION_URL=${ACTION_URL:-$ACTION_URL_DEFAULT}
ALLOW_NONDEMO=${ALLOW_NONDEMO:-0}

# ---------- 1) Query FortiGate (read‑only monitor endpoint locked to IPSec) ----------
URL="$FW_HOST/api/v2/monitor/vpn/ipsec/select"
log "🧠 Using endpoint: $URL"
RAW=$(curl -ksS -H "Authorization: Bearer $FW_TOKEN" "$URL")

# ---------- 2) Print RAW JSON for audit ----------
echo "—— Raw JSON ———————————————————————————"
jq . <<<"$RAW" || echo "$RAW"

# ---------- 3) Ask AI for human summary ----------
SUMREQ=$(jq -n --arg m "$MODEL" --argjson data "$(jq -c . <<<"$RAW" 2>/dev/null || echo '{}')" '{
  model:$m,
  messages:[
    {"role":"system","content":"You are a network NOC assistant. Reply in 5-8 short bullet points, plain English, no code blocks."},
    {"role":"user","content":("Summarize these IPSec tunnel states for a manager:\n\n" + ($data|tostring))}
  ],
  temperature:0.2
}')
echo "—— Summary ———————————————————————————"
AI_SUMMARY=$(curl -sS -X POST "$LMAAS_URL" -H "Authorization: Bearer $LMAAS_KEY" -H "Content-Type: application/json" -d "$SUMREQ" | jq -r '.choices[0].message.content')
printf '%s\n' "$AI_SUMMARY"

# ---------- 4) Local detection of DOWN tunnels (POSIX friendly) ----------
DOWN_TUNS_LIST=$(jq -r '
  [ .results[]? as $r | $r as $top | ($top.proxyid[]? | select(.status=="down") | ($top.name // .p2name // "unknown")) ]
  | unique | .[]' <<<"$RAW")
DOWN_COUNT=$(printf '%s\n' "$DOWN_TUNS_LIST" | sed '/^$/d' | wc -l | tr -d ' ')

# ---------- 5) Ask AI to PROPOSE ACTIONS (strict JSON) ----------
echo "—— AI‑Proposed Actions ———————————————————————————"
if [ "$DOWN_COUNT" -gt 0 ]; then
  # Build a small context for AI: list of down tunnels and a contract for output
  DOWN_CSV=$(printf '%s' "$DOWN_TUNS_LIST" | paste -sd ',' -)
  ACTION_PROMPT=$(cat <<'JSON'
Return ONLY strict JSON with this schema:
{
  "actions": [
    {
      "method": "POST",
      "url": "",
      "payload": {},
      "why": "",
      "risk": "low|medium|high"
    }
  ]
}
Rules:
- Only suggest safe, non‑disruptive actions like notifications.
- Prefer a single POST to a notify endpoint containing an array of tunnel names.
- Do NOT suggest config changes, reboots, or resets.
- If unsure, return {"actions":[]}.
JSON
)
  ACTIONREQ=$(jq -n --arg m "$MODEL" \
    --arg downs "$DOWN_CSV" \
    --arg raw "$(jq -c . <<<"$RAW" 2>/dev/null || echo '{}')" \
    --arg contract "$ACTION_PROMPT" '{
      model:$m,
      messages:[
        {"role":"system","content": $contract },
        {"role":"user","content": ("Tunnels down: " + $downs + "\nHere is the raw JSON (for reference): " + $raw) }
      ],
      temperature:0.1
    }')
  ACTIONRESP=$(curl -sS -X POST "$LMAAS_URL" -H "Authorization: Bearer $LMAAS_KEY" -H "Content-Type: application/json" -d "$ACTIONREQ")
  # Parse model JSON safely
  ACTIONS_JSON=$(jq -r '.choices[0].message.content | fromjson? | .actions // []' <<<"$ACTIONRESP" 2>/dev/null || echo '[]')
  printf '%s\n' "$ACTIONS_JSON" | jq . || printf '%s\n' "$ACTIONS_JSON"
else
  echo "No tunnels are DOWN — no actions needed."
  ACTIONS_JSON='[]'
fi

# ---------- 6) Normalize/whitelist actions to our demo endpoint ----------
# Consolidate to a single action to ACTION_URL with list of tunnels as payload
if [ "$DOWN_COUNT" -gt 0 ]; then
  # Build a canonical action regardless of AI output
  PAYLOAD=$(jq -n --arg list "$DOWN_TUNS_LIST" '($list | split("\n") | map(select(. != "")) ) as $arr | {type:"notify", tunnels:$arr, severity:"critical", source:"fw_agent_ai"}')
  CANON_ACTION_METHOD="POST"
  CANON_ACTION_URL="$ACTION_URL"
  echo "Proposed canonical action → $CANON_ACTION_METHOD $CANON_ACTION_URL"
  echo "Payload: $(printf '%s' "$PAYLOAD" | jq -c .)"
  DO_CALL=1
else
  DO_CALL=0
fi

# Safety: only allow default demo endpoint unless explicitly overridden
if [ "$DO_CALL" -eq 1 ] && [ "$ACTION_URL" != "$ACTION_URL_DEFAULT" ] && [ "$ALLOW_NONDEMO" != "1" ]; then
  warn "Safety block: refusing to call non‑demo endpoint ($ACTION_URL). Set ALLOW_NONDEMO=1 to override."
  DO_CALL=0
fi

# ---------- 7) Approval gate ----------
approve=no
if [ "$DO_CALL" -eq 1 ]; then
  case "$APPROVAL_MODE" in
    auto)
      echo "Approval mode: auto → proceeding without prompt."; approve=yes ;;
    deny)
      echo "Approval mode: deny → not taking action."; approve=no ;;
    ask|*)
      PROMPT="Approve sending 1 AI‑proposed notify POST to ${CANON_ACTION_URL}? [y/N] (${APPROVAL_TIMEOUT}s) "
      printf '%s' "$PROMPT"
      if read -r -t "$APPROVAL_TIMEOUT" reply 2>/dev/null; then :; else reply=""; fi
      case "$reply" in y|Y|yes|YES|Yes) approve=yes ;; *) approve=no ;; esac
      ;;
  esac
fi

# ---------- 8) Execute (or dry‑run) ----------
if [ "$approve" = "yes" ] && [ "$DO_CALL" -eq 1 ]; then
  if [ "$DRY_RUN" = "1" ]; then
    log "DRY‑RUN: would POST $CANON_ACTION_URL with payload: $(printf '%s' "$PAYLOAD" | jq -c .)"
  else
    log "🧩 Executing approved AI‑proposed action"
    curl -ksS -X "$CANON_ACTION_METHOD" "$CANON_ACTION_URL" \
      -H "Authorization: Bearer $FW_TOKEN" \
      -H "Content-Type: application/json" \
      -d "$PAYLOAD" \
      || warn "Action call failed"
  fi
else
  echo "No action executed."
fi

# ---------- 9) Exit code ----------
# 2 if any tunnels down (useful for CI/alerts), else 0
if [ "$DOWN_COUNT" -gt 0 ]; then exit 2; else exit 0; fi
