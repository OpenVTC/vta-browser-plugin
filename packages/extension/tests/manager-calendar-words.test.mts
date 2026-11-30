// The console's calendar words and checks: entries grouped and timed as the
// agent answered them, reminder and feed input read against the task schemas'
// own bounds, and a feed's one-click "add to calendar" links built only from
// the https address `feeds/create` answered (VTI-CAL-041, 050 – 053, 060).

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  FEED_REFRESH_NOTE,
  FEED_SECRET_WARNING,
  busyTargetProblem,
  entryKindWords,
  feedExpiry,
  feedLabelProblem,
  feedLinks,
  groupByDay,
  isClock,
  minutesWords,
  parseReminders,
  registrationWords,
  remindersWords,
  syncStatusWords,
  timeWords,
} from "../src/manager/calendar-words.ts";

test("entries group by the UTC day they start on, days in order, entries as answered", () => {
  const e = (s: string, id: string) => ({ id, period: { startsAt: s, endsAt: s } });
  const g = groupByDay([e("2027-03-02T09:00:00Z", "b"), e("2027-03-01T23:30:00Z", "a"), e("2027-03-02T08:00:00Z", "c")]);
  assert.deepEqual(
    g.map((d) => [d.day, d.entries.map((x) => x.id)]),
    [
      ["2027-03-01", ["a"]],
      ["2027-03-02", ["b", "c"]],
    ],
  );
});

test("an action item is one instant; an event a range, naming the end's day when it differs", () => {
  assert.equal(timeWords({ startsAt: "2027-03-01T09:00:00Z", endsAt: "2027-03-01T09:00:00Z" }), "09:00 UTC");
  assert.equal(timeWords({ startsAt: "2027-03-01T09:00:00Z", endsAt: "2027-03-01T10:30:00Z" }), "09:00–10:30 UTC");
  assert.equal(timeWords({ startsAt: "2027-03-01T22:00:00Z", endsAt: "2027-03-02T01:00:00Z" }), "22:00 UTC – 2027-03-02 01:00 UTC");
});

test("kinds and statuses read in words; an unknown one by its own name", () => {
  assert.equal(entryKindWords("notified"), "Told of");
  assert.equal(entryKindWords("personEvent"), "Invitation from a person");
  assert.equal(entryKindWords("other"), "other");
  assert.equal(registrationWords("waitlisted"), "on the waiting list");
  assert.equal(registrationWords(undefined), undefined);
  assert.equal(syncStatusWords("notSyncing"), "not read — calendar sync is off in this context");
  assert.equal(syncStatusWords("refused", "notAMember"), "refused (notAMember)");
});

test("vti_cal_041: reminders say where they came from, or that there are none", () => {
  assert.equal(minutesWords(10), "10 min");
  assert.equal(minutesWords(90), "1 h 30 min");
  assert.equal(minutesWords(1440), "1 day");
  assert.equal(remindersWords([60, 10], "event"), "1 h, 10 min before (suggested by the hosts)");
  assert.equal(remindersWords([], "alert"), "no reminders");
  assert.equal(remindersWords([5], "none"), "no reminders");
});

test("reminder input: up to four distinct whole minutes, 1 to four weeks; empty is none", () => {
  assert.deepEqual(parseReminders("10, 60 1440"), { ok: true, minutes: [10, 60, 1440] });
  assert.deepEqual(parseReminders(""), { ok: true, minutes: [] });
  assert.equal(parseReminders("1,2,3,4,5").ok, false);
  assert.equal(parseReminders("0").ok, false);
  assert.equal(parseReminders("40321").ok, false);
  assert.equal(parseReminders("10,10").ok, false);
  assert.equal(parseReminders("ten").ok, false);
});

test("quiet hours are HH:MM, 24-hour", () => {
  assert.equal(isClock("22:00"), true);
  assert.equal(isClock("7:00"), false);
  assert.equal(isClock("24:00"), false);
});

test("vti_cal_052: a feed lasts 1 to 365 days, and its expiry is whole seconds in UTC", () => {
  const now = Date.parse("2027-03-01T09:00:00.456Z");
  assert.deepEqual(feedExpiry(30, now), { ok: true, expiresAt: "2027-03-31T09:00:00Z" });
  assert.equal(feedExpiry(0, now).ok, false);
  assert.equal(feedExpiry(366, now).ok, false);
  assert.equal(feedLabelProblem("  "), "Give the feed a name, such as “Phone calendar”.");
  assert.equal(feedLabelProblem("x".repeat(101)), "A feed's name is at most 100 characters.");
  assert.equal(feedLabelProblem("Phone"), null);
});

test("vti_cal_060: a busy-time target names the holder by DID and the page", () => {
  assert.equal(busyTargetProblem("did:webvh:Qm:c.example", "p1"), null);
  assert.notEqual(busyTargetProblem("c.example", "p1"), null);
  assert.notEqual(busyTargetProblem("did:webvh:Qm:c.example", " "), null);
});

test("vti_cal_051: add-to-calendar links are built from the https address alone", () => {
  const address = "https://agent.example/calendar/feeds/abc123?k=s3cr3t";
  const links = feedLinks(address, "Phone & desk");
  assert.ok(links);
  assert.equal(links.https, address);
  assert.equal(links.webcal, "webcal://agent.example/calendar/feeds/abc123?k=s3cr3t");
  assert.equal(
    links.google,
    "https://calendar.google.com/calendar/render?cid=" + encodeURIComponent("webcal://agent.example/calendar/feeds/abc123?k=s3cr3t"),
  );
  assert.equal(
    links.outlook,
    "https://outlook.live.com/calendar/0/addfromweb?url=" + encodeURIComponent(address) + "&name=Phone%20%26%20desk",
  );
  assert.equal(
    links.office365,
    "https://outlook.office.com/calendar/0/addfromweb?url=" + encodeURIComponent(address) + "&name=Phone%20%26%20desk",
  );
});

test("a feed address that is not https, or carries credentials, offers no links", () => {
  assert.equal(feedLinks("http://agent.example/feed", "x"), null);
  assert.equal(feedLinks("https://user:pw@agent.example/feed", "x"), null);
  assert.equal(feedLinks("not a url", "x"), null);
});

test("the member is told the address is the key, and that providers refresh on their own schedule", () => {
  assert.match(FEED_SECRET_WARNING, /anyone who has it can read/);
  assert.match(FEED_SECRET_WARNING, /shown once/);
  assert.match(FEED_REFRESH_NOTE, /Google can take up to a day/);
  assert.match(FEED_REFRESH_NOTE, /five minutes/);
});
