# QueueKeeper

A personal bug-bounty triage agent that lives on a [Fly.io Sprite](https://fly.io/sprites) — built for Hacksgiving 2026.

**Live demo:** https://queuekeeper-b63ir.sprites.app

## Try it in 30 seconds

No typing needed — the home page has two one-click demos that fill the triage form and run the gate:

- **Demo 1 — documented behaviour:** a fee-rounding candidate whose own docs promise exactly that behaviour → `REJECT — NOT A BUG` (15/100).
- **Demo 2 — real defect:** a withdraw function with no ownership check, against docs that promise owner-only withdrawal → `PASS — TO POC GATE` (92/100).

## What it does

QueueKeeper works a bug-bounty program queue the way a disciplined hunter does — one surface at a time — and triages candidate findings through a **definitional gate before any duplicate check**:

- A **bug** is a failure to meet requirements or specifications (ISO/IEC/IEEE 24765).
- A **vulnerability** is a weakness exploitable or triggerable by a threat source (NIST).
- Documented intended behaviour is therefore **not a bug**, however real its impact — and a PoC that only works while impersonating a privileged role proves nothing.

Paste a candidate (plus the documentation excerpt it supposedly violates) and the agent returns an explainable verdict with a gate score:

| Verdict | Meaning |
|---|---|
| `PASS — TO POC GATE` | Defect-shaped: deviates from spec, reachable unprivileged. Build a local/fork PoC with controls. |
| `REJECT — NOT A BUG` | Behaviour matches its own documentation. |
| `REJECT — INVALID POC PREMISE` | Reproduction assumes privileged access an attacker cannot obtain. |
| `REJECT — OUT OF SCOPE` | Candidate sits outside the program's structured scope. |
| `FLAG — …` | Not enough evidence to classify; the gate says exactly what is missing. |

How the gate reads text (v3):

- **Word-boundary matching** — "undocumented" never matches "documented".
- **Negation-aware** — a signal phrase inside a negated clause ("the PoC does *not* require impersonating any role") is not counted as that signal.
- **Provenance-aware** — defect and reachability signals may only come from the observation; the documentation excerpt is the comparison baseline, never defect evidence (docs describing a working control cannot incriminate it).
- **A PASS requires a pertinent spec baseline** — defect vocabulary alone, or with an unrelated excerpt pasted in, is `FLAG — NO SPEC BASELINE`: the excerpt must share *substantive* vocabulary with the observation (the gate's own signal words and generic words do not count, so echoing the candidate's defect words back as "docs" is not a baseline), and it must be *commitment-shaped* — a clause that actually promises something (must / shall / only / capped / requires / checks / authorised …). The shared vocabulary must live *inside* a commitment clause, and the gate's own verdict verbs ("check", "missing", "bypass", "documented") never count as shared vocabulary — domain nouns do, including ones like "mint" or "caller". Since round 6 the clause must also be *property-shaped*: a control verb (check / verify / require / enforce / restrict / limit / cap / validate / authorise / ensure / exceed / reject / deny / confirm / match / sign / approve) must govern the shared nouns, or the clause must carry an explicit restriction shape ("only …", "must be the …") — "the admin role must rotate keys" and "the user balance must be shown" promise nothing testable and baseline nothing. A negated commitment is the absence of a promise and baselines nothing: the test is structural (a negator preceding the control, unless it directly follows a modal), so "there is no hard cap", "not subject to any cap" and "the cap is not enforced" all fail to baseline, while "must not exceed the cap" is a real limit and counts. The shared vocabulary must reach ≥2 distinct tokens inside a *single* qualifying clause, and at least one of them must be governed by the clause's control verb (within three content tokens on either side of it — "minting is capped", "checks the caller balance"); restriction shapes carry their governance in the shape itself. Cross-clause aggregation was tried and dropped: it let two unrelated clauses contribute one noun each, and even counted a single noun twice. A promise split across clauses therefore FLAGs and asks for a fuller excerpt — the fail-safe direction. Clause-wide negators ("nowhere", "absent") negate a commitment wherever they stand in it. Topical prose elsewhere in the excerpt still counts for nothing. Neutral topical prose ("accepts deposits; withdrawals are queued") promises nothing and baselines nothing. An explicit deviation claim in the observation also counts as a baseline. A bug is a failure to meet a specification; without the specification there is nothing to fail.
- **Pattern memory can demote** — every verdict is annotated with a **pattern memory** seeded from real, anonymised closures (known-issue matches, design choices, configuration observations); a strong known-issue pattern match with no spec excerpt demotes a PASS to FLAG.

Every verdict is written to a downloadable Markdown triage report, and the program queue persists on the Sprite's disk between sessions.

## Sprites connectors

Zero API keys live on the box. At runtime the agent discovers connectors through the Sprites gateway (`GET https://api.sprites.dev/v1/gateway/list`, from inside the Sprite):

- **OpenRouter (managed connector)** — connected. Used only to *narrate* a verdict; the gate decision itself never depends on an LLM. The connected OpenRouter connection currently has a **$0 prepaid balance**, so narration calls return `credits_exhausted`; the UI says so plainly and shows the gateway's answer verbatim instead of hiding it. (The owner deliberately runs this entry on the no-card Free plan; funding the narration credit was considered and declined.)
- **Tavily** — adapter implemented (`/extract` for program pages). Falls back to a direct fetch when no Tavily connection is present.
- Connector status is shown live on the home page. The gateway lists 57 providers for this Sprite's organisation — a listing is not a connection; only OpenRouter is connected.

## Architecture

```mermaid
flowchart LR
    Q[Program queue] --> T[Triage candidate]
    T --> G{Definitional gate}
    G -->|matches its own docs| R1[REJECT — NOT A BUG]
    G -->|privileged PoC premise| R2[REJECT — INVALID POC PREMISE]
    G -->|defect + spec baseline| P[PASS — TO POC GATE]
    G -->|no baseline / weak evidence| F[FLAG — evidence named]
    G --> M[Pattern memory annotation]
    M --> Rep[Downloadable triage report]
```

Single Sprite, single dependency-free Node.js service (`server.js`, managed as a Sprite service on port 8080):

```
Public Sprite URL
  └─ Node service
       ├─ Definitional gate (deterministic signal analysis + pattern memory)
       ├─ Gateway discovery → connector adapters (OpenRouter connected, Tavily ready)
       ├─ Program-page extraction (connector or direct fallback)
       └─ Persistent state on the Sprite disk: queue, verdict history, reports
```

## Run it

On any Sprite (or any Linux box with Node ≥ 18):

```bash
node server.js          # PORT env optional, default 8080
```

On a Sprite, register it as the HTTP service so it wakes on request:

```bash
sprite-env services create queuekeeper --cmd node --args server.js --http-port 8080
```

## Why an agent that says no?

Most agents demo what they can *do*. A bounty hunter's scarcest skill is knowing what **not** to file: every documented-behaviour "finding" burned on a real program costs reputation, time, and sometimes a submission fee. QueueKeeper encodes that judgement — research, gate, memory — in an agent that lives on its own little computer and keeps the queue honest.
