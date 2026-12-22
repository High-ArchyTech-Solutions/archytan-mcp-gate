# archytan-mcp-gate

[![M8ven Score](https://m8ven.ai/badge/mcp/high-archytech-solutions-archytan-mcp-gate-ouo48k?v=5021781bfd36f7ef05d74d80d1190a89)](https://m8ven.ai/mcp/high-archytech-solutions-archytan-mcp-gate-ouo48k?s=readme)

`archytan-mcp-gate` sits between an MCP host (Claude Code, Claude Desktop,
an IDE agent, your own agent) and an MCP tool server. Before any tool call
reaches the server, an [Archytan Lite](https://high-archy.tech/lite) gate
service has to authorize it. The MCP gate checks the signed receipt for that
decision and spends a single-use capability, and only then forwards the call.
A call the policy doesn't allow comes back to the agent as a tool error it
can read, and never reaches the server.

This repository is the MCP gate's source, under the Apache License 2.0. The
Archytan Lite gate service it talks to is a separate product, distributed as
a signed container image; its quickstart is in
[archytan-lite-community](https://github.com/High-ArchyTech-Solutions/archytan-lite-community).

## How it works

The host launches the MCP gate in place of the tool server, and the MCP gate
launches the server itself, so it becomes the only path between the agent
and its tools. For every `tools/call` it:

1. asks the Archytan Lite gate service to authorize the action the call maps
   to, on the resource the call names;
2. verifies the receipt the service returns: its fields must hash to the
   signed intent hash, the signature must be the service's key, and the
   receipt must describe exactly this call;
3. redeems the single-use capability that came with the ALLOW;
4. forwards the call to the tool server.

If any step fails, the call is refused and the server never sees it. The
agent never holds anything that could skip these steps: the MCP gate holds
the agent's credential, and the agent only ever speaks MCP.

## Requirements

- An Archytan Lite gate service with capabilities on
  (`ARCHYTAN_LITE_CAPABILITIES=on`). The tests run against version 2.7.0,
  the first whose policy can scope a role to named resources.
- A credential-bound caller for the agent, made with the service's
  `callergen`. The MCP gate never sends a role; the agent's role is whatever
  its credential holds.

## Install

Download the binary for your platform from this repository's
[releases](https://github.com/High-ArchyTech-Solutions/archytan-mcp-gate/releases).
`SHA256SUMS` covers every binary and is signed by the workflow that built
them, with [cosign](https://github.com/sigstore/cosign) keyless signing:

```sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.cosign.bundle \
  --certificate-identity-regexp '^https://github.com/High-ArchyTech-Solutions/archytan-mcp-gate/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum -c SHA256SUMS --ignore-missing
```

Or build it yourself with Go:

```sh
go install github.com/high-archytech-solutions/archytan-mcp-gate/v2/cmd/archytan-mcp-gate@latest
```

Each release also attaches `archytan-mcp-gate.mcpb`, an
[MCP bundle](https://github.com/modelcontextprotocol/mcpb) for hosts that
install them, and lists it in the
[MCP Registry](https://registry.modelcontextprotocol.io) as
`io.github.High-ArchyTech-Solutions/archytan-mcp-gate`. The host asks for
four things: an `mcp-gate.json` that names the tool server in its
`server` field (see [Configure](#configure)), the gate service's URL, the
agent's token file and the service's public key. The bundle carries the
builds for macOS and Linux on amd64 and arm64, and for Windows on amd64,
which Windows on Arm runs under emulation. `SHA256SUMS` covers it too.
The macOS builds aren't notarized by Apple, so macOS may refuse to run
one that arrived through a browser until you clear its quarantine
(`xattr -d com.apple.quarantine <file>`).

## Configure

Map each tool you want the agent to have to a policy action in
`mcp-gate.json`. `resource_id_arg` names the argument that identifies the
resource the call acts on:

```json
{
  "version": 1,
  "agent_uid": "agent-invoices",
  "tools": {
    "delete_invoice": { "action": "invoice.delete", "resource_type": "invoice", "resource_id_arg": "invoice_id" },
    "read_invoice":   { "action": "invoice.read",   "resource_type": "invoice", "resource_id_arg": "invoice_id" }
  }
}
```

Then point the host at the MCP gate instead of the tool server. The same
`mcpServers` entry works in Claude Desktop's `claude_desktop_config.json`
and a project's `.mcp.json`:

```json
{
  "mcpServers": {
    "invoices": {
      "command": "archytan-mcp-gate",
      "args": ["--config", "/etc/archytan/mcp-gate.json", "--", "node", "/opt/invoice-server/index.js"],
      "env": {
        "ARCHYTAN_MCP_GATE_URL": "https://gate.internal:8421",
        "ARCHYTAN_MCP_GATE_CALLER_TOKEN_PATH": "/etc/archytan/agent-invoices.token",
        "ARCHYTAN_MCP_GATE_PUBLIC_KEY_HEX": "<the gate service's receipt-signing public key>"
      }
    }
  }
}
```

| Variable | Meaning |
|---|---|
| `ARCHYTAN_MCP_GATE_URL` | Base URL of the Archytan Lite gate service. Plain `http` is accepted only to loopback, because every request carries the agent's credential. |
| `ARCHYTAN_MCP_GATE_CALLER_TOKEN_PATH` | File holding the agent's caller token. |
| `ARCHYTAN_MCP_GATE_PUBLIC_KEY_HEX` | The service's Ed25519 receipt-signing public key, in hex. Receipts signed by any other key are refused. |
| `ARCHYTAN_MCP_GATE_PQ_PUBLIC_KEY_PATH` | Optional. A PEM file with the service's ML-DSA-87 public key, as its `keygen -public-of` prints it. Needed only when the service mints version 3 receipts (Archytan Lite 2.11 with `ARCHYTAN_LITE_RECEIPT_VERSION=3`), which carry an ML-DSA signature beside the Ed25519 one; both must verify. Without it, version 3 receipts are refused. |
| `ARCHYTAN_MCP_GATE_HOLD_WAIT_SECONDS` | Optional. How long to wait for a person to answer an action the policy holds for approval, in whole seconds up to 3600. Default 0: don't wait, refuse at once. See [Actions held for a person's approval](#actions-held-for-a-persons-approval). |

The tool server can be named in `mcp-gate.json` instead of after `--`,
which suits a host or bundle that only lets you pass a config file:

```json
{
  "version": 1,
  "agent_uid": "agent-invoices",
  "server": { "command": "node", "args": ["/opt/invoice-server/index.js"] },
  "tools": {
    "read_invoice": { "action": "invoice.read", "resource_type": "invoice", "resource_id_arg": "invoice_id" }
  }
}
```

The host's entry is then `"args": ["--config", "/etc/archytan/mcp-gate.json"]`.
The command runs exactly as written and inherits the MCP gate's
environment, the same as after `--`. Name the server in one place: with a
`server` in the config and a command after `--`, the MCP gate refuses to
start rather than pick one.

`mcp-gate.json` is read as strictly as host messages are. An unknown
field, a key that repeats or differs only in case at any depth, and text
that isn't valid UTF-8 or escapes an unpaired surrogate all stop the MCP
gate at startup, so a second `server` can't quietly decide which program
runs.

### A resource named by several arguments

Some tool servers name the resource a call acts on with more than one
argument. GitHub's MCP server takes `owner` and `repo` separately, and its
write tools add a `branch`. List them in `resource_id_args` instead of
`resource_id_arg`, and the MCP gate joins their values with `/` into the
resource id it sends:

```json
"get_file_contents": { "action": "repo.read", "resource_type": "repo", "resource_id_args": ["owner", "repo"] },
"push_files": { "action": "repo.push", "resource_type": "repo_branch", "resource_id_args": ["owner", "repo"], "resource_id_path_arg": "branch" }
```

A `push_files` call with owner `acme`, repo `web-shop` and branch
`feature/login` is authorized as `acme/web-shop/feature/login`. With
Archytan Lite 2.7.0's grants, the policy can then scope the agent's role:

```json
{ "action": "repo.read", "grants": [{ "roles": ["repo_agent"], "resource_ids": ["acme/web-*"] }] },
{ "action": "repo.push", "grants": [{ "roles": ["repo_agent"], "resource_ids": ["acme/web-*/feature/**"] }] }
```

The agent can read the `acme/web-*` repositories and push to their
`feature/` branches. A push to `main`, or to another owner's repository, is
refused.

- Each `resource_id_args` value must be a single name. A value containing
  `/` or `\` is refused, because joined with the others it would name a
  different resource: owner `a/b` with repo `c` reads the same as owner `a`
  with repo `b/c`, and only the MCP gate knows which argument a segment came
  from.
- `resource_id_path_arg` is joined last and may span several segments, like
  a branch name. There's at most one, since two values with separators in
  them could be split more than one way.
- Every listed argument must be there as a non-empty string. A missing one
  is refused, never left out of the id: a tool that fills in a default, such
  as the default branch, would act on a resource the id doesn't name.
  Numbers and other types are refused too.
- The joined id is then Archytan Lite's to judge. Under a rule scoped by
  resource it refuses `..`, empty segments and characters outside its
  grammar before any grant is matched, so `feature/../main` doesn't reach
  `main`.
- Write patterns in the tool's own casing. Lite compares exact bytes and a
  grant only allows, so a variant such as `ACME/web-shop` is refused.

Scope each tool at the level its id actually names. An argument left out of
the id doesn't narrow anything: `push_files` takes a `files` array, so scope
it by repository and branch, never by file path, and `get_file_contents`
takes an optional `ref` and a `sha` that overrides it, so scope reads by
repository. Branch scoping covers only the tools that take a branch; merging
a pull request into `main` is `merge_pull_request`, which names a pull
request number, so give it an action of its own.

An MCP gate older than 2.8.0 refuses to start with a config that uses
`resource_id_args`, rather than ignore it.

### Actions held for a person's approval

An Archytan Lite 2.9.0 policy can hold an action until a person approves it
(a `hold` block on the action, with the approver roles and a ttl). The
service answers such a request with a HOLD instead of an ALLOW, and a HOLD
is never an allow: nothing is forwarded, and no capability exists, until a
person with an approver role approves it. The MCP gate handles it like
this:

1. A `202` counts as a hold only if its receipt verifies with the key the
   MCP gate sent, says HOLD, describes this call, and the hold's id is the
   receipt's id. Anything else is a plain refusal.
2. If waiting is on, it reads `GET /v1/holds/{id}` every two seconds until
   the hold is answered, the hold's expiry (plus two seconds of grace for
   clock skew) passes, the wait limit runs out, or the host cancels the
   call. Reading a hold mints nothing.
3. Once approved, it repeats the authorize request once, with the same
   idempotency key, and accepts the answer only if it checks out: the HOLD
   receipt it carries verifies under the call's own key and describes this
   call, the resolution receipt verifies under `hold:` plus the HOLD
   receipt's id (which is what ties an approval to that hold), both name the
   same action and resource, and a capability came with it. The approver's
   name is on the resolution receipt, not on the call, so the usual
   comparison with the request is made on the HOLD receipt. Then it redeems
   the capability and forwards the call, as for any other ALLOW.
4. A hold that is denied, expires, or is refused because the policy no
   longer allows the action ends the call with a tool error that names the
   hold and says what happened, so the agent, and whoever reads the
   transcript, know a person was asked. So does an approval that can no
   longer be collected.

`ARCHYTAN_MCP_GATE_HOLD_WAIT_SECONDS` sets the longest the MCP gate waits
for the answer, in whole seconds up to 3600. **The default is 0: it doesn't
wait.** A held action is refused at once with a message that says it is held
as hold `<id>` and that this gate is set not to wait. The reason is that
MCP hosts commonly give up on a tool call after about a minute, and a call
that waits longer than its host does gets abandoned: the person may then
approve something nobody is waiting for. Pick a value below your host's
tool-call timeout, say 45, if you want the agent to wait for a person who is
at their desk, and leave it at 0 where approvals take longer. The MCP gate
sends no progress notifications while it waits, so a host that doesn't
extend its timeout on progress will not wait longer than its own limit
whatever you set here. While a call waits, the calls behind it wait too,
since calls run in the order the agent issued them.

Each attempt uses a fresh idempotency key, so asking again after a refusal
opens a new hold; an approval is used only by the call that opened its hold.

## Serve it over HTTPS, for a hosted agent

Some agents reach tools only over the network: a hosted assistant's custom
connectors run in its provider's cloud and can't start a program on your
machine. `archytan-mcp-gate-http` serves the MCP gate to them over MCP's
Streamable HTTP transport, with OAuth sign-in:

```sh
archytan-mcp-gate-http --public-url https://mcp.example.com \
  --passphrase-file /etc/archytan/owner.passphrase \
  -- archytan-mcp-gate --config /etc/archytan/mcp-gate.json
```

It is a transport, not a second gate. Each MCP session starts its own
`archytan-mcp-gate` with the arguments after `--` and this process's
environment, and every message goes through that process exactly as it
would from a local host, so authorization, receipts, capabilities and holds
all happen there. What the front adds:

- **Only its owner can connect a client.** A client registers itself, sends
  you to the front's sign-in page, and gets a bearer token once you type
  the passphrase (OAuth 2.1 with PKCE). The agent's Archytan Lite credential
  stays in the gate's environment and never reaches the client. Five wrong
  passphrases lock sign-in for 15 minutes, and a refresh token used twice
  signs that client out.
- **A session belongs to the sign-in that opened it**, and each has its own
  gate and tool server process. `--max-sessions` caps them; idle ones end.
- **It refuses what the gate would refuse before routing it**: a message
  whose keys repeat or differ only in case, invalid text, a batch, or a
  browser `Origin` you haven't allowed.
- **A call that waits on a hold stays open.** Answers stream as server-sent
  events with keepalives, and a client that stops waiting has its call
  cancelled in the gate, as a local host's would be.

It serves plain HTTP only on a loopback address, for a TLS proxy such as
Caddy on the same machine; give `--tls-cert` and `--tls-key` to serve TLS
itself. Sign-ins are kept in memory, so a restart signs clients out.
[examples/muse-email](examples/muse-email) puts a hosted agent's Gmail
behind it, with reads allowed and every write held for your approval.

## What it does on the wire

- **Tools the policy doesn't cover are hidden and refused.** `tools/list`
  shows the agent only mapped tools, and a call to any other name is refused
  without reaching the service or the server. `resources/*`, `prompts/*`,
  `completion/*`, `tasks/*` and unknown methods are refused, and those
  capabilities are removed from what the server advertises.
- **The host can't widen the server's scope.** MCP roots let a host tell a
  server which folders to work in, and servers that honour them (the
  reference filesystem server, for one) swap their configured folders for
  the host's list. Behind the MCP gate, the folders you give the server in
  its command are the ones it keeps: the gate removes roots from what the
  host declares, answers or refuses a server's request for roots, and drops
  roots change notifications.
- **Both protocol generations pass.** The MCP gate relays the `initialize`
  handshake and MCP 2026-07-28: `server/discover`, requests that carry their
  own capabilities, `input_required` round trips for elicitation and
  sampling, and `subscriptions/listen`, narrowed to tool list changes. Each
  round of a call that stops to ask the user something is authorized and
  spent on its own, since each is a call the server may act on.
- **A message that reads two ways is refused.** JSON parsers disagree on an
  object whose keys repeat or differ only in case, and on text that isn't
  valid UTF-8 or escapes an unpaired surrogate. A host message like that is
  refused before anything is authorized or forwarded, so the MCP gate and
  the server always agree on the call that was decided.
- **Refusals read as tool results.** A refused call comes back as a tool
  result with `isError` set and a plain explanation the model can act on.
- **The agent's trace reaches the decision.** A W3C `traceparent` in a tool
  call's `params._meta` is passed to the service, so its log lines and
  version 2 receipt carry the agent's trace id. Trace context never changes
  a decision.
- **Calls run in the order the agent issued them**, while pings,
  notifications and cancellations are never held up behind them.
- **Cancellation is honoured at every step.** Cancelled before the
  capability is redeemed: nothing is spent or executed. Cancelled after
  forwarding: the cancellation is relayed to the server, the only party
  that can still stop it.
- **The tool server doesn't outlive the MCP gate.** When the gate exits it
  closes the server's input, then asks the server to stop, then forces it.
  On Windows the server also runs in a job object, so it's stopped even if
  the gate itself is killed. Elsewhere a killed gate leaves the server to
  exit at the end of its input, as MCP stdio servers do.

## Tested with

| Host or server | Through the MCP gate |
|---|---|
| MCP TypeScript client SDK 2.3.1, `initialize` handshake | Works |
| Same SDK, `auto` negotiation | Works. Reaches a server's MCP 2026-07-28 support, and falls back to `initialize` when the server predates it |
| Same SDK, pinned to 2026-07-28 | Works with a 2026-07-28 server. With an older server it fails at connect, as the SDK intends |
| Same SDK, reusing a cached discovery result | Works, and the host's roots still don't reach the server |
| MCP TypeScript server SDK 2.3.1 (both protocol generations) | Works with every client mode above |
| `@modelcontextprotocol/server-filesystem` 1.0.0 (`initialize` only) | Works, and keeps its configured folder |

## What it doesn't cover

- It protects what the agent reaches through it. Make it the only path:
  list the tool server only through the MCP gate's entry, and give the
  server's own credentials to that entry alone. An agent with a
  general-purpose shell can still start the server by hand, and Claude
  Code and Claude Desktop give Claude a shell and file tools of their
  own. For them, [locked-workspace](locked-workspace/) makes a workspace
  where the MCP gate's tools are the only way to the paths you protect.
- The policy decides which actions the agent may take on which resources.
  Within an allowed action, the server's own arguments and configuration set
  its reach, including any argument the resource id doesn't name.
- It governs tools. Resources, prompts and completions don't pass.

## Security

Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes.
Past advisories are listed there, including
[GHSA-9ff5-c4g4-rx92](https://github.com/High-ArchyTech-Solutions/archytan-lite-community/security/advisories/GHSA-9ff5-c4g4-rx92),
fixed in 2.5.1 and 2.6.0.

## Build and test

```sh
go test ./...
```

The tests in `testing/mcpgate` drive the real binary between a scripted
host, a fixture tool server and a real Archytan Lite gate service. By
default they run the published, signed service image with Docker. To use
local binaries instead, set `ARCHYTAN_LITE_BIN` and
`ARCHYTAN_LITE_KEYGEN_BIN`. Without either, they skip and say why; CI sets
`ARCHYTAN_MCP_GATE_E2E_REQUIRED=1` so they can't pass by skipping.

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE). The
Archytan Lite gate service is licensed separately.
