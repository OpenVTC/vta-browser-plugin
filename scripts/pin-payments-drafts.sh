#!/usr/bin/env bash
# Pins the draft `payments/*` tasks this wallet sends from the draft family
# written in VTI's `payments` branch (`vti-specs-payments/specs`), not the
# official registry. Provisional: the family moves to an Affinidi trust-task
# repository later, and this script goes with it.
#
# Usage: VTI_DIR=<a checkout of VTI's payments branch> scripts/pin-payments-drafts.sh
# (default: ../verifiable-trust-infrastructure-worktrees/payments beside this repo's parent).
# Then `npm run tasks:generate -w @openvtc/pnm-core` and commit the toml, the lock,
# the vendored bundles and src/specs. Needs the `trust-tasks` CLI.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
VTI_DIR="${VTI_DIR:-$here/../../verifiable-trust-infrastructure-worktrees/payments}"
specs="$VTI_DIR/vti-specs-payments/specs"
[ -d "$specs" ] || { echo "no draft specs at $specs: set VTI_DIR" >&2; exit 1; }

cd "$here/packages/core"
rm -rf payments-registry
trust-tasks registry build --specs "$specs" \
  --type-uri-prefix "https://trust-tasks.affinidi.com" --out payments-registry

# Only what the wallet sends. A draft changes in place, so re-take the bytes.
tasks=(
  payments/community/approvers/enrol/start/0.1
  payments/community/approvers/enrol/finish/0.1
  payments/providers/status/0.1
  payments/instruments/list/0.1
  payments/instruments/get/0.1
  payments/instruments/enrol/0.1
  payments/instruments/authorize/0.1
  payments/instruments/delete/0.1
)
for t in "${tasks[@]}"; do trust-tasks -C . remove "affinidi:$t" >/dev/null 2>&1 || true; done
trust-tasks -C . add "${tasks[@]/#/affinidi:}"
trust-tasks -C . check
