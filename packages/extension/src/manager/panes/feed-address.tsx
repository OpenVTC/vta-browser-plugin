// The one moment a feed's address is on screen, with one-click "add to
// calendar" links and a QR code. Used by the Feeds panel and by the connect
// wizard's Google fallback. The address is a bearer secret (VTI-CAL-051): it
// lives in the caller's component state only — never stored, never logged — and
// is gone when this is closed.

import { QrCode } from "../../did-qr-view.js";
import { font, t } from "../../theme.js";
import { Button, CopyButton, Note } from "../../ui.js";
import { FEED_REFRESH_NOTE, FEED_SECRET_WARNING, feedLinks } from "../calendar-words.js";

const row = { display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" as const };

export function NewFeedAddress({ address, label, onClose }: { address: string; label: string; onClose: () => void }) {
  const links = feedLinks(address, label);
  return (
    <Note tone="warn">
      <div style={{ display: "grid", gap: 10 }}>
        <strong>Your new feed's address</strong>
        <span>{FEED_SECRET_WARNING}</span>
        <code style={{ fontFamily: font.mono, fontSize: t.xs, wordBreak: "break-all" }}>{address}</code>
        <div style={row}>
          <CopyButton value={address} label="Copy address" title="the feed's address" />
          {links && (
            <>
              <Button onClick={() => window.open(links.google, "_blank", "noopener")}>Add to Google Calendar</Button>
              <Button onClick={() => window.open(links.webcal, "_self")}>Add to Apple Calendar</Button>
              <Button onClick={() => window.open(links.outlook, "_blank", "noopener")}>Add to Outlook.com</Button>
              <Button onClick={() => window.open(links.office365, "_blank", "noopener")}>Add to Microsoft 365</Button>
            </>
          )}
        </div>
        {links && (
          <div style={{ ...row, alignItems: "flex-start" }}>
            <QrCode text={links.webcal} size={168} />
            <span style={{ fontSize: t.xs, maxWidth: 320 }}>
              Scan with your phone's camera to subscribe in its calendar. The code holds the address, so keep it as private
              as the address itself.
            </span>
          </div>
        )}
        <span style={{ fontSize: t.xs }}>{FEED_REFRESH_NOTE}</span>
        <div>
          <Button onClick={onClose}>I have it — hide the address</Button>
        </div>
      </div>
    </Note>
  );
}
