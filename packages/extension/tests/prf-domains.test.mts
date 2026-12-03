// Each passkey ceremony evaluates the PRF salt of the key it opens, and only
// that (security review, finding 3). A ceremony in the wrong domain either
// wraps a key its own ceremony can never open, or opens a key it should not.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const src = (f: string) => readFileSync(new URL(`../src/${f}`, import.meta.url), "utf8");

test("the wallet unlock evaluates the holder and VTA approver salts only", () => {
  const unlock = src("webauthn-prf-unlock.ts");
  const body = unlock.slice(
    unlock.indexOf("export async function runPrfUnlockCeremony"),
    unlock.indexOf("export async function runDomainCeremony"),
  );
  assert.match(body, /prfDomainSalt\(root, "holder"\)/);
  assert.match(body, /prfDomainSalt\(root, "vtaApprover"\)/);
  assert.doesNotMatch(body, /stepUpApprover|signInUv/);
});

test("each approval surface runs its own domain's ceremony", () => {
  assert.match(src("approver-consent.tsx"), /runStepUpApproverCeremony\(/);
  assert.doesNotMatch(src("approver-consent.tsx"), /runApproverUnlockCeremony\(|runPrfUnlockCeremony\(/);
  assert.match(src("confirm.tsx"), /runApproverUnlockCeremony\(/);
  assert.match(src("sign-in-view.tsx"), /runSignInApprovalCeremony\(/);
});

test("minting and starting the VTA approver use its domain, not the holder's", () => {
  const options = src("options.tsx");
  const mint = options.slice(options.indexOf("mintApproverIdentity(store") - 600, options.indexOf("mintApproverIdentity(store"));
  assert.match(mint, /runDomainCeremony\(chrome\.runtime\.id, "vtaApprover"\)/);
  const start = options.slice(options.indexOf("async function startApproving"), options.indexOf("type: RUNTIME_UNLOCK_APPROVER"));
  assert.match(start, /runDomainCeremony\(chrome\.runtime\.id, "vtaApprover"\)/);
});

test("the approver is started with the unlock's second output, never the holder's", () => {
  for (const f of ["unlock-wallet.ts", "popup.tsx"]) {
    const s = src(f);
    const approver = s.slice(s.indexOf("type: RUNTIME_UNLOCK_APPROVER"), s.indexOf("type: RUNTIME_UNLOCK_APPROVER") + 200);
    assert.match(approver, /base64url\.encode\(approverPrfOutput\)/, f);
  }
});
