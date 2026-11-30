// The member's calendar at their VTA: the tasks the wallet asks, with only the
// members given, and how an entry is read without inventing what the VTA did
// not answer (VTI-CAL-001 – 071).

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  calendarAlertsClear,
  calendarAlertsSet,
  calendarBusyShare,
  calendarEntryHolder,
  calendarEntryKind,
  calendarEntryTitle,
  calendarExport,
  calendarFeedsCreate,
  calendarFeedsList,
  calendarFeedsRevoke,
  calendarList,
  calendarListAll,
  calendarReceiptsList,
  calendarSettingsShow,
  calendarSettingsUpdate,
  calendarSync,
} from "../dist/calendar/index.js";

const AGENT = { holder: { did: "did:key:zWallet" }, service: { did: "did:webvh:QmAgent:agent.example" } };
const COMMUNITY = "did:webvh:QmCommunity:community.example";
const HOST = "did:webvh:QmBob:people.example";
const SPEC = "https://trusttasks.org/spec/";

function recordingSender(replies) {
  const sent = [];
  const queue = Array.isArray(replies) ? [...replies] : null;
  return {
    sent,
    async send(envelope, opts) {
      sent.push({ envelope, opts });
      return queue ? queue.shift() : replies;
    },
  };
}

test("list asks calendar/list 0.4 with only the filters given, addressed to the VTA", async () => {
  const s = recordingSender({ items: [] });
  await calendarList(s, AGENT, { contextIds: ["personal"], tiers: ["mine"], from: undefined });
  const { envelope, opts } = s.sent[0];
  assert.equal(envelope.type, `${SPEC}vta/calendar/list/0.4`);
  assert.deepEqual(envelope.payload, { contextIds: ["personal"], tiers: ["mine"] });
  assert.equal(envelope.issuer, AGENT.holder.did);
  assert.equal(envelope.recipient, AGENT.service.did);
  assert.equal(opts.expectedResponseType, `${SPEC}vta/calendar/list/0.4#response`);
});

test("listAll follows cursors and stops on one answered twice", async () => {
  const e = (n) => ({ contextId: "c", tier: "mine", period: { startsAt: `2027-01-0${n}T10:00:00Z`, endsAt: `2027-01-0${n}T11:00:00Z` } });
  const s = recordingSender([
    { items: [e(1)], nextCursor: "a" },
    { items: [e(2)], nextCursor: "b" },
    { items: [e(3)], nextCursor: "a" },
  ]);
  const all = await calendarListAll(s, AGENT);
  assert.equal(all.length, 3);
  assert.deepEqual(s.sent[1].envelope.payload, { cursor: "a" });
  assert.deepEqual(s.sent[2].envelope.payload, { cursor: "b" });
  assert.equal(s.sent.length, 3);
});

test("an entry is read by what the VTA answered, and a notified entry has no title", () => {
  const period = { startsAt: "2027-01-01T10:00:00Z", endsAt: "2027-01-01T11:00:00Z" };
  const event = { eventId: "evt_aaaaaaaaaaaaaaaa", title: "Build night", status: "published", sequence: 1 };
  const notified = { contextId: "c", tier: "notified", community: COMMUNITY, eventId: event.eventId, period, event };
  assert.equal(calendarEntryKind(notified), "notified");
  assert.equal(calendarEntryTitle(notified), undefined, "never a title for a notified entry (VTI-CAL-020)");
  assert.equal(calendarEntryKind({ contextId: "c", tier: "mine", period, community: COMMUNITY, event }), "communityEvent");
  assert.equal(calendarEntryKind({ contextId: "c", tier: "mine", period, host: HOST, event }), "personEvent");
  assert.equal(calendarEntryHolder({ contextId: "c", tier: "mine", period, host: HOST }), HOST);
  assert.equal(calendarEntryKind({ contextId: "c", tier: "mine", period, hosting: true, host: HOST, event }), "hosting");
  const item = { contextId: "c", tier: "mine", period, community: COMMUNITY, actionItem: { actionId: "a", title: "Send minutes", dueAt: period.startsAt, status: "open" } };
  assert.equal(calendarEntryKind(item), "actionItem");
  assert.equal(calendarEntryTitle(item), "Send minutes");
  const session = { contextId: "c", tier: "mine", period, community: COMMUNITY, event, session: { sessionId: "ses_x", title: "Keynote", seat: "held" } };
  assert.equal(calendarEntryKind(session), "session");
  assert.equal(calendarEntryTitle(session), "Keynote");
});

test("settings: show names the context; update sends only what changes, null clears quiet hours", async () => {
  const s = recordingSender({ settings: { contextId: "c", sync: true, defaultReminderMinutes: [] } });
  await calendarSettingsShow(s, AGENT, "c");
  assert.deepEqual(s.sent[0].envelope.payload, { contextId: "c" });
  assert.equal(s.sent[0].envelope.type, `${SPEC}vta/calendar/settings/show/0.1`);
  await calendarSettingsUpdate(s, AGENT, "c", { sync: true, quietHours: null });
  assert.deepEqual(s.sent[1].envelope.payload, { contextId: "c", sync: true, quietHours: null });
  assert.equal(s.sent[1].envelope.type, `${SPEC}vta/calendar/settings/update/0.1`);
});

test("sync: one context, or every one when none is named", async () => {
  const s = recordingSender({ results: [] });
  await calendarSync(s, AGENT, "c");
  await calendarSync(s, AGENT);
  assert.deepEqual(s.sent[0].envelope.payload, { contextId: "c" });
  assert.deepEqual(s.sent[1].envelope.payload, {});
});

test("busy sharing names the page and whether to share, nothing else", async () => {
  const s = recordingSender({ share: { contextId: "c", target: { holder: COMMUNITY, pageId: "p1" }, enabled: true } });
  await calendarBusyShare(s, AGENT, "c", { holder: COMMUNITY, pageId: "p1" }, true);
  assert.equal(s.sent[0].envelope.type, `${SPEC}vta/calendar/busy/share/0.1`);
  assert.deepEqual(s.sent[0].envelope.payload, { contextId: "c", target: { holder: COMMUNITY, pageId: "p1" }, enabled: true });
});

test("feeds: create, list and revoke", async () => {
  const s = recordingSender([{ feed: {}, url: "https://agent.example/feeds/secret" }, { items: [] }, { feed: {} }]);
  const made = await calendarFeedsCreate(s, AGENT, { label: "Phone", contextIds: ["c"], expiresAt: "2028-01-01T00:00:00Z", detail: undefined });
  assert.equal(made.url, "https://agent.example/feeds/secret");
  assert.deepEqual(s.sent[0].envelope.payload, { label: "Phone", contextIds: ["c"], expiresAt: "2028-01-01T00:00:00Z" });
  await calendarFeedsList(s, AGENT, { includeRevoked: true });
  assert.deepEqual(s.sent[1].envelope.payload, { includeRevoked: true });
  await calendarFeedsRevoke(s, AGENT, "feed_1");
  assert.equal(s.sent[2].envelope.type, `${SPEC}vta/calendar/feeds/revoke/0.1`);
  assert.deepEqual(s.sent[2].envelope.payload, { feedId: "feed_1" });
});

test("receipts and export", async () => {
  const s = recordingSender([{ items: [] }, { ics: "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n" }]);
  await calendarReceiptsList(s, AGENT, "c", { community: COMMUNITY });
  assert.deepEqual(s.sent[0].envelope.payload, { contextId: "c", community: COMMUNITY });
  const ics = await calendarExport(s, AGENT, { includeReceipts: true });
  assert.match(ics.ics, /BEGIN:VCALENDAR/);
  assert.deepEqual(s.sent[1].envelope.payload, { includeReceipts: true });
});

test("alerts: set and clear name the event at its community", async () => {
  const s = recordingSender([{ alert: {} }, { changed: true }]);
  await calendarAlertsSet(s, AGENT, "c", COMMUNITY, "evt_aaaaaaaaaaaaaaaa", [60, 10]);
  assert.deepEqual(s.sent[0].envelope.payload, { contextId: "c", community: COMMUNITY, eventId: "evt_aaaaaaaaaaaaaaaa", reminderMinutes: [60, 10] });
  await calendarAlertsClear(s, AGENT, "c", COMMUNITY, "evt_aaaaaaaaaaaaaaaa");
  assert.equal(s.sent[1].envelope.type, `${SPEC}vta/calendar/alerts/clear/0.1`);
});
