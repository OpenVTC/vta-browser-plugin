# @openvtc/pnm-demo-rp

A test page for the wallet's two DID sign-in flows — REST SIOPv2 (`login`) and
DIDComm (`loginDidcomm`). It serves a page that calls `window.vtaWallet` exactly
as a real relying party would, against a control plane of your choosing (the
live one, or a `did-hosting-control` on localhost), and shows what came back.
It asserts nothing itself: the point is to make the round-trip observable, with
the wallet's own console alongside.

```sh
npm run dev:demo-rp
# or
node packages/demo-rp/login-harness.mjs
```

| Env | Default | |
|---|---|---|
| `PORT` | `4041` | |
| `HOST` | `127.0.0.1` | |
| `CONTROL_DID` | — | the RP's control DID, prefilled into the form |
| `MEDIATOR_DID` | — | the RP's mediator DID, prefilled into the form |
| `BASE_URL` | — | the RP's REST base, for the SIOP path |

The page's origin needs a host permission granted in the wallet before the
provider is injected (see `src/host-permissions.ts`).
