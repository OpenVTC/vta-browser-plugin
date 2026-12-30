// A DID the page names may be as long as a post-quantum did:peer is.

import test from "node:test";
import assert from "node:assert/strict";

import { MAX_DID_CHARS } from "@openvtc/pnm-core/vtc";
import { directoryPageParamsRefusal } from "../src/directory-page.ts";
import { electionsPageParamsRefusal } from "../src/elections-page.ts";
import { gitPageParamsRefusal } from "../src/git-page.ts";
import { notificationsPageParamsRefusal } from "../src/notifications-page.ts";
import { roomsPageParamsRefusal } from "../src/room-page-policy.ts";

const calls = [
  ["publishCard", directoryPageParamsRefusal],
  ["list", electionsPageParamsRefusal],
  ["linkAccount", gitPageParamsRefusal],
  ["list", notificationsPageParamsRefusal],
  ["offers", roomsPageParamsRefusal],
] as const;

for (const [op, refusal] of calls) {
  test(`${refusal.name}: a DID of ${MAX_DID_CHARS} characters is one, and a longer one is not`, () => {
    const said = (length: number) => String((refusal as (p: unknown) => string | null)({ op, hostDid: "did:peer:2.".padEnd(length, "V") }));
    assert.doesNotMatch(said(MAX_DID_CHARS), /hostDid/);
    assert.match(said(MAX_DID_CHARS + 1), /hostDid must be a DID/);
  });
}
