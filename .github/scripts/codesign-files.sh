#!/usr/bin/env bash
# Signs each file named on stdin (one path per line) with the Wendy code-signing
# service. Each file gets two detached CMS signatures over its SHA-384, written
# to OUT_DIR as <name>.mldsa.p7s (ML-DSA-65) and <name>.ecdsa.p7s (ECDSA P-384).
# A 429 or 503 answer is retried a bounded number of times; any other failure
# exits nonzero, so nothing is released unsigned.
#
# Usage: codesign-files.sh OUT_DIR < file-list
# Env: CODESIGN_URL (the sign/blob endpoint); CODESIGN_TOKEN (the job's OIDC
# token). The token goes to curl on stdin, never in argv or the log.
# Test: python3 .github/scripts/codesign_files_test.py
set -euo pipefail
out="${1:?usage: codesign-files.sh OUT_DIR < file-list}"
: "${CODESIGN_URL:?}" "${CODESIGN_TOKEN:?}"
mkdir -p "$out"
response="$(mktemp)"
trap 'rm -f "$response"' EXIT

while IFS= read -r file; do
  [ -n "$file" ] || continue
  digest="$(sha384sum < "$file" | cut -d' ' -f1)"
  for pair in mldsa:ml-dsa ecdsa:ecdsa; do
    suffix="${pair%%:*}" algorithm="${pair#*:}"
    body="$(jq -nc --arg digest "$digest" --arg algorithm "$algorithm" \
      '{digest: $digest, digest_alg: "sha384", format: "cms", request_timestamp: true, algorithm: $algorithm}')"
    attempt=1
    while :; do
      : > "$response"
      status="$(printf 'Authorization: Bearer %s\n' "$CODESIGN_TOKEN" |
        curl -sS --max-time 60 -o "$response" -w '%{http_code}' -H @- --json "$body" "$CODESIGN_URL")" || status=000
      [[ ($status == 429 || $status == 503) && $attempt -lt 5 ]] || break
      sleep "$attempt"
      attempt=$((attempt + 1))
    done
    if [ "$status" != 200 ]; then
      echo "::error::signing $file ($algorithm) failed with HTTP $status: $(head -c 500 "$response")" >&2
      exit 1
    fi
    sig="$out/$(basename "$file").$suffix.p7s"
    jq -er 'select(.format == "cms" and (.envelope | length > 0)) | .envelope' "$response" | base64 -d > "$sig"
    echo "$sig"
  done
done
