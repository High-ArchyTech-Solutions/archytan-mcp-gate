# Changelog

Releases up to 2.6.0 were built from Archytan Lite's own repository and
published on
[archytan-lite-community](https://github.com/High-ArchyTech-Solutions/archytan-lite-community/releases).
This repository holds the same code from 2.6.0 on.

## Unreleased

- New `archytan-mcp-gate-http`: serves the MCP gate over MCP's Streamable
  HTTP transport with OAuth 2.1 sign-in (dynamic client registration, PKCE,
  rotating refresh tokens) for agents that reach tools only over the
  network, such as a hosted assistant's custom connectors. Each session runs
  its own `archytan-mcp-gate`, which still makes every decision. Messages
  that could be read two ways are refused before they are routed.
- New example, `examples/muse-email`: a hosted agent's Gmail with reads
  allowed and every draft, send, label change and delete held for the
  owner's approval.

## 2.10.0 (2026-12-12)

- Supports version 3 receipts from Archytan Lite 2.11, which a service
  mints when it's started with `ARCHYTAN_LITE_RECEIPT_VERSION=3` and an
  ML-DSA-87 key (FIPS 204). Each one is signed twice, by the service's
  Ed25519 key and by its ML-DSA-87 key. Before, the MCP gate refused them
  as an unknown receipt version.
- New `ARCHYTAN_MCP_GATE_PQ_PUBLIC_KEY_PATH`: a PEM file with the service's
  ML-DSA-87 public key, as the service's `keygen -public-of` prints it. The
  bundle has it as an optional setting. With it, both signatures must
  verify on an ALLOW receipt, a HOLD receipt and a hold's resolution.
  Without it, a version 3 receipt is refused and the call doesn't run: the
  MCP gate never accepts one on its Ed25519 signature alone. Version 1 and
  2 receipts are checked as before, and one that carries ML-DSA fields is
  refused, since its signature doesn't cover them.
- The end-to-end tests run a real version 3 service when
  `ARCHYTAN_LITE_RECEIPT_V3=1`: a call runs once with the right key, and is
  refused with no key or with another service's ML-DSA key.
- Built with Go 1.27.5, which fixes security issues in `encoding/json`,
  `mime` and `net/http`. Go 1.27 is also the first release with
  `crypto/mldsa`, so 1.27.5 is the module's minimum.

## 2.9.0 (2026-11-24)

- Supports the human hold in Archytan Lite 2.9.0, where a policy holds an
  action until a person with an approver role approves it. Before, the
  service's `202 HOLD` was refused as "the gate did not allow this action",
  and since every attempt used a fresh key, asking again only opened
  another hold, so an approval could never be used. Now a `202` counts as a
  hold only if its receipt verifies with the call's own key, says HOLD,
  describes the call, and its hold id is the receipt's id. If waiting is
  on, the MCP gate reads the hold every two seconds until it is answered,
  expires, the wait limit passes, or the host cancels, then repeats the
  authorize request once with the same key. It accepts that answer only if
  the HOLD receipt it carries verifies and describes the call, the
  resolution receipt verifies under `hold:` plus the HOLD receipt's id and
  names the same action and resource, and a capability came with it. A hold
  that is denied, expires, is refused, or can no longer be collected ends
  the call with a message that names the hold and says a person was asked.
- New `ARCHYTAN_MCP_GATE_HOLD_WAIT_SECONDS`, the longest to wait, in whole
  seconds up to 3600. It defaults to 0, which doesn't wait: a held action is
  refused at once, naming the hold. Hosts commonly stop waiting for a tool
  call after about a minute, so a longer default would leave approvals for
  calls nobody is waiting on. The MCP gate sends no progress notifications
  while it waits. The bundle's settings don't include the option yet, so a
  bundle install doesn't wait.
- Hardening: an ordinary ALLOW is now accepted only if its signed receipt
  also says ALLOW. The decision in the response body isn't signed, so a
  genuine HOLD or BLOCK receipt relabelled ALLOW in the body used to pass
  verification. Redeeming the capability would still have refused it.
- The receipt code accepts a HOLD decision, so a HOLD receipt verifies.
- Holds need an Archytan Lite 2.9.0 service. Against an earlier one nothing
  changes, since it never answers `202`.

## 2.8.1 (2026-11-12)

- Built with Go 1.26.11, which fixes CVE-2026-97054: an HTTP/1 server that
  caps a request's size with `MaxBytesReader` could crash if its handler
  read the request body while the response header was being written. The
  MCP gate runs no HTTP server, so it wasn't exposed, but scanners mark
  every build on an earlier Go, and this one clears them. Go 1.26.11 also
  fixes eleven issues in how the toolchain builds a hostile package that
  uses cgo (CVE-2026-97033 to CVE-2026-97043); the MCP gate uses no cgo.
  Nothing else changes.

## 2.8.0 (2026-10-28)

- A tool's resource can be named by several arguments: `resource_id_args`
  joins their values with `/`, for servers such as GitHub's that take
  `owner` and `repo` separately, and `resource_id_path_arg` adds one more,
  joined last, that may span segments, like a branch. With Archytan Lite
  2.7.0's grants, a policy can then scope a role to `acme/web-*`, or to
  `acme/web-*/feature/**` for pushes. A `resource_id_args` value containing
  `/` or `\` is refused, since joined with the others it would name a
  different resource, and a listed argument that's missing is refused
  rather than left out of the id. `resource_id_arg` works as before. An
  MCP gate older than this one refuses a config that uses the new fields.
- The end-to-end tests run against Archytan Lite 2.7.0.
- `locked-workspace/` makes a Claude Code workspace, for Claude Code and
  Claude Desktop's local sessions, where the MCP gate's tools are the only
  way to the paths you protect: deny rules remove Claude's shell and file
  tools, and a PreToolUse hook that fails closed refuses every tool it
  doesn't name, including the ones Claude Desktop adds to a session. No
  change to the MCP gate itself.

## 2.7.0 (2026-10-21)

- Releases attach `archytan-mcp-gate.mcpb`, an MCP bundle for hosts that
  install them, and are listed in the MCP Registry as
  `io.github.High-ArchyTech-Solutions/archytan-mcp-gate`. The bundle is
  covered by the signed `SHA256SUMS` and rebuilds to the same bytes from
  the tag, like the binaries.
- The tool server can be named in `mcp-gate.json`'s `server` (`command`
  and `args`) instead of after `--`, for hosts and bundles that only pass
  a config file. Naming it in both places, or in neither, stops the MCP
  gate at startup.
- `mcp-gate.json` is held to the rule host messages are: an object whose
  keys repeat or differ only in case, at any depth, and text that isn't
  valid UTF-8 or escapes an unpaired surrogate are refused at startup.
  Before, the last of two repeated keys won without a word. A config that
  loaded before and has neither still loads.

## 2.6.3 (2026-10-20)

- Built with Go 1.26.10, which fixes CVE-2026-111943: certificate checks
  refuse chains through eight intermediates from one certificate
  authority. The MCP gate checks the Archytan Lite gate service's
  certificate with Go's verifier, and the agent's credential travels on
  that connection, so a build on an earlier Go could accept a chain
  through them. Nothing else changes.

## 2.6.2 (2026-10-20)

- The MCP gate's source is published here under the Apache License 2.0,
  and releases are built and signed from it. No change in behavior from
  2.6.0.
- The module path is `github.com/high-archytech-solutions/archytan-mcp-gate/v2`,
  as Go requires for version 2 tags, so `go install` can fetch a release.

## 2.6.1 (not released)

- Tagged and built, then withdrawn before release: its module path lacked
  the `/v2` suffix, so Go tools couldn't fetch it by version. The tag stays
  as it was; 2.6.2 is the same code with the corrected path.

## 2.6.0 (2026-10-16)

- Relays MCP 2026-07-28 as well as the `initialize` handshake:
  `server/discover`, requests that carry their own capabilities,
  `input_required` round trips for elicitation and sampling, and
  `subscriptions/listen`, narrowed to tool list changes. The host's roots
  still don't reach the server, and a server that asks for them is refused.
- Refusals of a 2026-07-28 call carry `resultType`, so 2026-07-28 clients
  show the model the reason.
- Carries the fix from 2.5.1.

## 2.5.1 (2026-10-16)

- Security fix for
  [GHSA-9ff5-c4g4-rx92](https://github.com/High-ArchyTech-Solutions/archytan-lite-community/security/advisories/GHSA-9ff5-c4g4-rx92):
  refuses a host message whose keys repeat or differ only in case, or whose
  text isn't valid UTF-8 or escapes an unpaired surrogate, before anything
  is authorized or forwarded.

## 2.5.0 (2026-10-13)

- Passes a W3C `traceparent` from a tool call's `params._meta` to the
  Archytan Lite gate service, so its log lines and version 2 receipts carry
  the agent's trace id.

## 2.3.1 (2026-10-01)

- The host can't widen the tool server's scope through MCP roots: the MCP
  gate removes the host's roots from `initialize`, answers a server's
  `roots/list` itself, and drops roots change notifications.

## 2.3.0 (2026-09-29)

- A refused redemption names the new reason the service can give: the
  action is no longer allowed by the current policy.

## 2.2.0 (2026-09-28)

- First release: every `tools/call` is authorized by the Archytan Lite gate
  service, its receipt verified and its single-use capability redeemed
  before it's forwarded. Signed downloads for macOS, Linux and Windows from
  2.2.1.
