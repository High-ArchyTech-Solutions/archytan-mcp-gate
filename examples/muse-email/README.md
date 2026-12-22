# A hosted agent's email, held for your approval

This example puts a hosted assistant's email behind Archytan Lite. The
agent can search and read your mail, and every draft, send, label change or
delete waits until you approve that one action. It was written for a Meta
Muse agent, whose custom connectors run in Meta's cloud and can only reach
tools over HTTPS. Any MCP client that connects to a Streamable HTTP server
with OAuth works the same way.

```
Muse (Meta's cloud) ──HTTPS + OAuth──▶ Caddy ──▶ archytan-mcp-gate-http
                                                   │ one per session
                                                   ▼
                                     archytan-mcp-gate ──▶ Archytan Lite (decides, signs)
                                                   │ only after ALLOW
                                                   ▼
                                     Gmail MCP server (holds the Google credentials)
```

What reaches Meta: a bearer token for this server, issued after you type
your passphrase, and the results of the calls you allow. What stays on your
server: the agent's Archytan Lite credential, the Gmail credentials, the
policy and the signed log.

## What the agent gets

| Tool | Action | Without you | Resource on the receipt |
|---|---|---|---|
| `search_emails` | `email.read` | runs | the search query |
| `read_email` | `email.read` | runs | the message id |
| `draft_email` | `email.draft` | waits for you | the subject |
| `send_email` | `email.send` | waits for you | the subject |
| `modify_email` | `email.modify` | waits for you | the message id |
| `delete_email` | `email.delete` | waits for you | the message id |

A reply and a forward are `send_email` calls, so they wait too. The other
13 tools the Gmail server offers (batch deletes, filters, labels,
attachment downloads that write to disk) are hidden from the agent and
refused if it calls them anyway.

## Set it up

You need a server with a public DNS name, Docker, Go 1.27.5 or later,
Node.js for the Gmail server, and Caddy (or another TLS proxy).

1. **Start Archytan Lite** with this folder's `policy.json`, capabilities
   on and bound callers, as in steps 1 and 2 of the
   [Archytan Lite README](https://github.com/High-ArchyTech-Solutions/archytan-lite-community#gate-an-agents-mcp-tools).
   Holds need Archytan Lite 2.9.0 or later and version 2 or 3 receipts.

2. **Make two credentials** with `callergen`, and put both records in
   `callers.json`:

   ```sh
   callergen -caller-id muse-archie -role muse_agent   # the agent's; save the token as agent.token
   callergen -caller-id owner       -role owner        # yours, for approving; keep it off this server if you can
   ```

3. **Sign the Gmail server in** to your Google account once, as the user
   that will run the gate. Its README says where `gcp-oauth.keys.json`
   goes:

   ```sh
   npx @gongrzhe/server-gmail-autoauth-mcp auth
   ```

   Pin the version you checked in `mcp-gate.json` once it works, so an
   update can't change which tools exist under the same names.

4. **Build both programs:**

   ```sh
   go install github.com/high-archytech-solutions/archytan-mcp-gate/v2/cmd/archytan-mcp-gate@latest
   go install github.com/high-archytech-solutions/archytan-mcp-gate/v2/cmd/archytan-mcp-gate-http@latest
   ```

5. **Write a passphrase** of at least 16 characters into a file only you can
   read, such as `~/.archytan/owner.passphrase`. You type it once when you
   connect the agent.

6. **Start the HTTPS front** behind Caddy (this folder's `Caddyfile`, with
   your DNS name):

   ```sh
   export ARCHYTAN_MCP_GATE_URL=http://127.0.0.1:8421
   export ARCHYTAN_MCP_GATE_CALLER_TOKEN_PATH=$HOME/.archytan/agent.token
   export ARCHYTAN_MCP_GATE_PUBLIC_KEY_HEX=<the public key keygen printed>
   export ARCHYTAN_MCP_GATE_HOLD_WAIT_SECONDS=240

   archytan-mcp-gate-http \
     --public-url https://mcp.example.com \
     --passphrase-file $HOME/.archytan/owner.passphrase \
     -- archytan-mcp-gate --config /path/to/examples/muse-email/mcp-gate.json
   ```

7. **Connect the agent.** In Muse, Settings > Connectors > Add custom
   connector, with the URL `https://mcp.example.com/mcp`. Muse opens this
   server's sign-in page; type your passphrase and press Allow.

8. **Close the other ways to your mail.** The gate only decides what goes
   through it. In Muse, disconnect the built-in Gmail connector and set
   direct email protocols to Deny, so this connector is the agent's only way
   to your mailbox. If the agent is paired with a computer where your mail
   app is signed in, switch Mail off in its app permissions too.

## Approve a held action

When the agent sends, Archytan Lite answers HOLD and the call waits. List
what's waiting, and answer it, with your own credential:

```sh
curl -s http://127.0.0.1:8421/v1/holds -H "Authorization: Bearer $(cat owner.token)"
curl -s -X POST http://127.0.0.1:8421/v1/holds/<hold_id>/approve -H "Authorization: Bearer $(cat owner.token)"
curl -s -X POST http://127.0.0.1:8421/v1/holds/<hold_id>/deny    -H "Authorization: Bearer $(cat owner.token)"
```

Only then does the gate mint the single-use capability and let the call
run. Your approval is one signed receipt that names you.

## What it doesn't cover yet

Read these before you rely on it:

- **You approve while the call waits.** The MCP gate collects an approval
  only for the call that opened the hold, and only while that call is
  still waiting, up to `ARCHYTAN_MCP_GATE_HOLD_WAIT_SECONDS`. If the agent
  gives up first and asks again, that's a new hold. Muse's tool-call time
  limit isn't published; 240 seconds is a starting guess, so try one send
  and adjust. A hold nobody answers ends as a refusal, which is the safe
  side.
- **A hold shows the subject, not the recipients or the text.** The gate
  names a resource from one string argument, and `send_email` takes its
  recipients as a list. Check the agent's own activity log before you
  approve, until the gate can show more of the call.
- **Nothing tells you a hold is waiting.** Archytan Lite sends no
  notifications, so you have to look.
- **Sign-ins live in memory.** Restarting `archytan-mcp-gate-http` signs
  the agent out, and you connect it again in Muse.
- **The gate only governs this connector.** Anything the agent does with
  its own built-in tools, on its own cloud computer or on a paired device,
  never passes through here. Step 8 is what narrows that, and it relies on
  the agent's settings, not on Archytan Lite.
- **Untested against Muse itself and against a live Archytan Lite with
  this policy.** The HTTPS front's own tests pass, and a run through the
  real MCP gate showed unmapped tools hidden and a call refused when the
  gate service was down. Whether Archytan Lite accepts a subject or a
  search query, with its spaces and punctuation, as a resource id hasn't
  been checked. If it refuses one, the call is refused, never let through.
