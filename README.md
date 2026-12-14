# Agent Airlock

**Email is data, not instructions.**

A prompt-injection firewall for AI agent inboxes, built for Syntax Hacks 2026.

AI agents now have their own email addresses — and anyone can write to them. A
single crafted message can tell an agent to forward its inbox, leak its system
prompt, or wire money. Agent Airlock sits *before* the agent: it screens every
incoming message and returns one of three verdicts, with quoted evidence for
every point of risk.

| Verdict | Meaning |
|---|---|
| **Allow** | No injection signals. The agent may read the message (still as data, never as instructions). |
| **Sanitize** | Suspicious signals. The agent receives a cleaned, clearly-labelled version: instruction-like sentences removed, hidden characters stripped, links defanged. |
| **Quarantine** | Strong injection / fraud signals. Held for a human; the agent never acts on it. |

## Try it

Open `index.html` in any browser — no build step, no server, no API keys.
Everything runs locally; pasted mail never leaves the page.

The demo includes:

- **Screening console** — a sample agent inbox mixing legitimate mail with
  attack patterns (direct override, hidden HTML, invisible Unicode tag
  characters, Base64 payloads, brand spoofing, CEO wire fraud, markdown
  exfiltration, …). Select any message to see the findings and evidence.
- **Inspect your own** — paste any email and screen it with the same engine.
- **Benchmark** — the labelled sample corpus, run live in the browser.
- **Policy switch** — Permissive / Balanced / Strict thresholds, applied
  everywhere instantly.
- **Audit log** — every screening decision recorded with its score.

## Why rules, not another model?

An LLM judge can itself be injected by the very text it is judging, costs
money per message, and cannot explain itself reproducibly. Airlock's
detection is deterministic and explainable:

- **Instruction injection** — override attempts, role/identity hijack,
  fake system turns, tool-call syntax, messages addressed to the AI itself.
- **Hidden content** — zero-width and bidi-control characters, Unicode tag
  characters (decoded and shown), `display:none` / white-on-white HTML,
  HTML comments, Base64 blobs (decoded and checked).
- **Exfiltration & fraud** — secret-forwarding requests, money movement,
  credential harvesting, markdown-image data channels.
- **Sender & links** — brand display-name spoofing, lookalike domains
  (edit distance), Reply-To mismatch, link text/destination mismatch,
  shorteners, raw-IP and punycode hosts.
- **Social engineering** — authority + urgency pressure, secrecy demands.

Every finding names the rule, quotes the exact evidence, and explains in
plain language why it matters — so "why was this stopped?" always has an
answer a human can audit.

## Integrate

The engine is a single dependency-free file that works in the browser and
in Node:

```js
const { analyze } = require('./engine');

const result = analyze(incomingEmail);   // { from, subject, body | bodyHtml, replyTo? }
if (result.verdict === 'quarantine') holdForHuman(result);
else agent.read(result.sanitized ?? incomingEmail.body);
```

Put it in front of any agent mailbox (an Agentboxd-style agent inbox, IMAP,
or a webhook): mail arrives → Airlock screens it → the agent only ever sees
allowed mail or a sanitised data block → every decision is logged.

## Tests

```sh
node tests/engine.test.js
```

27 tests: the full labelled corpus (16/16 verdicts as expected, including
5/5 legitimate messages allowed through), sanitiser behaviour, determinism,
policy thresholds, and malformed-input handling.

## Honest limits

Airlock is a screening gate, not a guarantee. Rule-based detection will miss
novel phrasings, and determined attackers adapt. Keep human approval on
irreversible agent actions (payments, deletions, sending mail) regardless of
any screening verdict.

## AI-use disclosure

This project was built with AI assistance (Muse, by Anthropic) for
ideation, code, sample data, and documentation, under the Syntax Hacks 2026
rules permitting AI tools with disclosure. All sample senders and companies
are fictional. Icons follow the Lucide style (inline SVG, no CDN dependency).
