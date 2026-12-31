// Keeps the background's service worker running while somebody waits for it.
//
// Chrome can stop a worker after 30 seconds without activity. A task or a prompt
// may take longer, and the worker holds the waiting call in memory: whoever
// waits for its answer would then get none. An open port does not count as
// activity (since Chrome 114), a call of an extension API does. So the worker
// makes a harmless one every 20 seconds while something is open. Its own timer
// does it: Chrome slows the timers of a page that is hidden for long.

/** Under Chrome's 30 seconds, with room for a timer that comes late. */
export const KEEP_AWAKE_EVERY_MS = 20_000;

export interface KeepAwakeDeps {
  /** Any extension API call. May fail: the next one follows. */
  ping: () => Promise<unknown>;
  setInterval: (fn: () => void, ms: number) => unknown;
  clearInterval: (timer: unknown) => void;
}

/** A `chrome.runtime.onMessage` listener; `true` says that it answers later. */
type MessageListener<S> = (message: unknown, sender: S, sendResponse: (response?: unknown) => void) => boolean;

export interface KeepAwake {
  /** Keep the worker awake until the returned function is called. */
  hold: () => () => void;
  /** Keep it awake until `work` has ended, well or not: for work that goes on
   *  after the message that asked for it was answered. */
  during: <T>(work: Promise<T>) => Promise<T>;
  /** Wrap a message listener: awake from a message until its answer. */
  whileAnswering: <S>(listener: MessageListener<S>) => MessageListener<S>;
}

export function createKeepAwake(deps: KeepAwakeDeps): KeepAwake {
  let open = 0;
  let timer: unknown;

  const ping = (): void => {
    deps.ping().catch(() => {
      // The next one follows.
    });
  };

  const hold = (): (() => void) => {
    if (open++ === 0) timer = deps.setInterval(ping, KEEP_AWAKE_EVERY_MS);
    let held = true;
    return () => {
      if (!held) return;
      held = false;
      if (--open === 0) deps.clearInterval(timer);
    };
  };

  return {
    hold,
    during: (work) => work.finally(hold()),
    whileAnswering: (listener) => (message, sender, sendResponse) => {
      const release = hold();
      let answersLater = false;
      try {
        answersLater = listener(message, sender, (response) => {
          release();
          sendResponse(response);
        });
      } finally {
        // Without `true` no answer will come.
        if (!answersLater) release();
      }
      return answersLater;
    },
  };
}

/** The background's own. */
export const backgroundAwake = createKeepAwake({
  ping: () => chrome.runtime.getPlatformInfo(),
  setInterval: (fn, ms) => setInterval(fn, ms),
  clearInterval: (timer) => clearInterval(timer as ReturnType<typeof setInterval>),
});
