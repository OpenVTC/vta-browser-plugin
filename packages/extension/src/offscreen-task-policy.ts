// What the offscreen document refuses to request, whoever asked — the checks
// that must not live in `page-task-policy.ts`, because that module is bundled
// into `background.js` and some of these URIs may appear only in the offscreen
// document's own bundle.
//
// `rooms/keys/file-key` returns a room file's key. It is reached only through
// `@openvtc/pnm-core/rooms/files` in `room-files-offscreen.ts`, never through a
// requested task, and CI fails if its slug appears in any bundle but the
// offscreen document's (docs/invariants/key-material.md). Pages are refused it
// anyway — the whole `rooms/` family is — so this is the console's path.
//
// Import this module only from `offscreen.ts`.

import { materialTaskRefusal } from "./page-task-policy.js";

const ROOM_FILE_KEY_PREFIX = "https://trusttasks.org/spec/rooms/keys/file-key/";

/** Why no extension surface may have the offscreen document request `typeUri`,
 *  or `null`: the shared key-material refusals plus the offscreen-only ones. */
export function offscreenTaskRefusal(typeUri: string): string | null {
  if (typeUri.startsWith(ROOM_FILE_KEY_PREFIX)) {
    return `${typeUri} returns key material, and no part of this wallet asks for it. Use the CLI.`;
  }
  return materialTaskRefusal(typeUri);
}
