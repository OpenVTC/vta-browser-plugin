// Answering an event's registration questions when registering for an event a
// person invited the member to (`vta/events/invited/respond/0.1`, VTI-PEV-032 –
// 037; the questions themselves are VTI-EVT-034).
//
// The questions are exactly those `vta/events/invited/show` answered — nothing
// is added, reworded or guessed — and each answer is checked against the
// question's own kind and the schema's bounds before it is sent: a `text`
// answer of at most 500 characters, a `choice` that is one of its `choices`, a
// `boolean` that is yes or no, and every `required` question answered. The
// answers go to the host unchanged, through the member's agent.

/** A question as `vta/events/invited/show` answers it. */
export interface InvitedQuestion {
  questionId: string;
  label: string;
  kind: "text" | "choice" | "boolean";
  choices?: readonly string[];
  required?: boolean;
}

/** What the member has entered so far, by question: free text, a choice, or yes/no. */
export type AnswerDraft = Record<string, string | boolean | undefined>;

export const TEXT_ANSWER_MAX = 500;

/** Start a draft from the answers the member already gave, where the agent
 *  answered them (VTI-PEV-041) — only for questions still asked. */
export function draftFrom(
  questions: readonly InvitedQuestion[],
  given: { readonly [questionId: string]: string | boolean | undefined } | undefined,
): AnswerDraft {
  const out: AnswerDraft = {};
  for (const q of questions) {
    const v = given?.[q.questionId];
    if (v !== undefined) out[q.questionId] = v;
  }
  return out;
}

/**
 * The answers to send, or what is wrong with the draft. An unanswered
 * optional question is left out; an empty text answer counts as unanswered.
 */
export function answersFor(
  questions: readonly InvitedQuestion[],
  draft: AnswerDraft,
): { ok: true; answers: Record<string, string | boolean> } | { ok: false; problems: Record<string, string> } {
  const answers: Record<string, string | boolean> = {};
  const problems: Record<string, string> = {};
  for (const q of questions) {
    const v = draft[q.questionId];
    const empty = v === undefined || (typeof v === "string" && v.trim() === "");
    if (empty) {
      if (q.required) problems[q.questionId] = "This question needs an answer.";
      continue;
    }
    switch (q.kind) {
      case "text":
        if (typeof v !== "string") problems[q.questionId] = "Answer in words.";
        else if (v.length > TEXT_ANSWER_MAX) problems[q.questionId] = `At most ${TEXT_ANSWER_MAX} characters.`;
        else answers[q.questionId] = v;
        break;
      case "choice":
        if (typeof v !== "string" || !(q.choices ?? []).includes(v)) problems[q.questionId] = "Choose one of the answers offered.";
        else answers[q.questionId] = v;
        break;
      case "boolean":
        if (typeof v !== "boolean") problems[q.questionId] = "Answer yes or no.";
        else answers[q.questionId] = v;
        break;
    }
  }
  return Object.keys(problems).length > 0 ? { ok: false, problems } : { ok: true, answers };
}
