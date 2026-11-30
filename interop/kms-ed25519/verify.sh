#!/usr/bin/env bash
# Verify every KMS-signed case in interop/kms-ed25519/<provider>/ through the three real entry points:
# the Rust command-line verifier, `python -m decision_cert verify`, and the npm package's
# verifySequentialDocument (the WebAssembly build). Each verdict must match the case's expectation in
# cases.json; any disagreement exits 1. Run from the repository root after `wasm/build.sh`:
#
#   interop/kms-ed25519/verify.sh [wasm/dist]
set -euo pipefail
cd "$(dirname "$0")/../.."
PKG="${1:-wasm/dist}"
(cd rust && cargo build -q --features cli)
RUST=rust/target/debug/decision-cert
fail=0
for cases in interop/kms-ed25519/*/cases.json; do
  dir="$(dirname "$cases")"; provider="$(basename "$dir")"
  read -r tenant flow env now < <(python3 -c 'import json,sys;m=json.load(open(sys.argv[1]));print(m["tenant"],m["flow"],m["env"],m["now"])' "$cases")
  args=(--keys "$dir/keys.json" --tenant "$tenant" --flow "$flow" --env "$env" --now "$now")
  while read -r case valid error; do
    cert="$dir/$case.cert.json"
    r=0; "$RUST" verify "$cert" "${args[@]}" >/dev/null 2>&1 || r=$?
    p=0; (cd python && uv run -q python -m decision_cert verify "../$cert" --keys "../$dir/keys.json" \
      --tenant "$tenant" --flow "$flow" --env "$env" --now "$now") >/dev/null 2>&1 || p=$?
    w="$(node -e '
      const fs = require("fs"), dc = require(require("path").resolve(process.argv[1]));
      const [cert, keys, tenant, flow, env, now] = process.argv.slice(2);
      const v = dc.verifySequentialDocument(fs.readFileSync(cert, "utf8"), tenant, fs.readFileSync(keys, "utf8"), flow, env, now);
      const e = v.verification && v.verification.error;
      console.log(!e ? "ok" : typeof e === "string" ? e : (e.kind || e.code || JSON.stringify(e)));
    ' "$PKG" "$cert" "$dir/keys.json" "$tenant" "$flow" "$env" "$now")"
    want_exit=$([ "$valid" = true ] && echo 0 || echo 1)
    want_wasm=$([ "$valid" = true ] && echo ok || echo "$error")
    status=ok
    if [ "$r" != "$want_exit" ] || [ "$p" != "$want_exit" ] || [ "$w" != "$want_wasm" ]; then status=DISAGREE; fail=1; fi
    printf '%-4s %-15s rust=%s python=%s wasm=%-13s expected=%s  %s\n' "$provider" "$case" "$r" "$p" "$w" \
      "$([ "$valid" = true ] && echo valid || echo "$error")" "$status"
  done < <(python3 -c 'import json,sys
for c in json.load(open(sys.argv[1]))["cases"]: print(c["case"], str(c["valid"]).lower(), c["error"])' "$cases")
done
exit $fail
