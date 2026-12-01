// Answering an event's registration questions for an invitation from a person
// (`vta/events/invited/respond/0.1`, VTI-PEV-032 – 037, VTI-EVT-034): the
// questions as the agent answered them, each answer checked against its kind
// and the schema's bounds, and nothing added that the member did not give.

import { test } from "node:test";
import assert from "node:assert/strict";

import { answersFor, draftFrom, TEXT_ANSWER_MAX, type InvitedQuestion } from "../src/manager/invited-answers.ts";

const Q: InvitedQuestion[] = [
  { questionId: "diet", label: "Dietary needs", kind: "text" },
  { questionId: "track", label: "Which track?", kind: "choice", choices: ["Rust", "TypeScript"], required: true },
  { questionId: "photos", label: "OK to be photographed?", kind: "boolean", required: true },
];

test("a complete draft answers every question, optional ones only when given", () => {
  assert.deepEqual(answersFor(Q, { track: "Rust", photos: false }), { ok: true, answers: { track: "Rust", photos: false } });
  assert.deepEqual(answersFor(Q, { diet: "vegan", track: "TypeScript", photos: true }), {
    ok: true,
    answers: { diet: "vegan", track: "TypeScript", photos: true },
  });
});

test("a required question left unanswered is named", () => {
  const r = answersFor(Q, { diet: "  " });
  assert.equal(r.ok, false);
  assert.deepEqual(Object.keys((r as { problems: object }).problems).sort(), ["photos", "track"]);
});

test("each answer is held to its kind and bounds", () => {
  const r = answersFor(Q, { diet: "x".repeat(TEXT_ANSWER_MAX + 1), track: "Go", photos: "yes" });
  assert.deepEqual((r as { problems: Record<string, string> }).problems, {
    diet: `At most ${TEXT_ANSWER_MAX} characters.`,
    track: "Choose one of the answers offered.",
    photos: "Answer yes or no.",
  });
  assert.equal(answersFor(Q, { diet: "x".repeat(TEXT_ANSWER_MAX), track: "Rust", photos: true }).ok, true);
});

test("no questions: nothing is sent", () => {
  assert.deepEqual(answersFor([], {}), { ok: true, answers: {} });
});

test("a draft starts from the member's own earlier answers, only for questions still asked", () => {
  assert.deepEqual(draftFrom(Q, { track: "Rust", gone: "old answer" }), { track: "Rust" });
  assert.deepEqual(draftFrom(Q, undefined), {});
});
