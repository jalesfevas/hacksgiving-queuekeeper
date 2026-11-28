'use strict';
/*
 * QueueKeeper — a personal bug-bounty triage agent living on a Fly.io Sprite.
 *
 * It triages bounty programs and candidate findings the way a disciplined
 * hunter does: research -> definitional gate -> duplicate/pattern memory ->
 * verdict. Its signature move is saying NO: documented intended behaviour is
 * not a bug (ISO/IEC/IEEE 24765 bug = failure to meet requirements;
 * NIST vulnerability = weakness exploitable by a threat source), and a PoC
 * that assumes privileged access proves nothing.
 *
 * Connectors: the agent discovers Sprites connectors at runtime through the
 * gateway list endpoint (no keys ever live on this box). Every connector is
 * an adapter with a local fallback, so a missing/unfunded connector degrades
 * the agent, never kills it.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const dns = require('dns');

const PORT = process.env.PORT || 8080;
const DATA_DIR = path.join(__dirname, 'data');
const STATE_FILE = path.join(DATA_DIR, 'state.json');
const REPORTS_DIR = path.join(DATA_DIR, 'reports');
const GATEWAY = 'https://api.sprites.dev/v1/gateway';

fs.mkdirSync(REPORTS_DIR, { recursive: true });

/* ------------------------------------------------------------------ state */
const SEED_PATTERNS = [
  {
    id: 'seed-known-issue-yield',
    title: 'Keeper claims unclaimed staking yield after the claim period ends',
    keywords: ['yield', 'unclaimed', 'keeper', 'staking', 'claim', 'period'],
    outcome: 'Closed — matched a known issue',
    lesson: 'Read the program known-issue list before filing. If the program text expressly reserves the impact, the duplicate gate can still close it — price that risk in before building the PoC.',
  },
  {
    id: 'seed-config-observation',
    title: 'Live protocol parameter matches its own documented specification but looks aggressive',
    keywords: ['parameter', 'configuration', 'governance', 'specification', 'documented', 'value'],
    outcome: 'Not filed — not a bug',
    lesson: 'A proven live state whose mechanism matches its documented specification is a configuration observation, not a defect. The remedy is privileged, so there is no threat-source exploit.',
  },
  {
    id: 'seed-documented-fee',
    title: 'Fee rounding favours the protocol exactly as the whitepaper describes',
    keywords: ['fee', 'rounding', 'whitepaper', 'documented', 'favours', 'protocol'],
    outcome: 'Not a bug — documented intended behaviour',
    lesson: 'Documented intended behaviour fails the definitional gate before any duplicate check. Impact does not convert documentation into a defect.',
  },
  {
    id: 'seed-privileged-poc',
    title: 'Finding only reproduces while impersonating a privileged role',
    keywords: ['impersonating', 'privileged', 'role', 'mint', 'admin', 'attacker', 'assume'],
    outcome: 'Invalid — PoC assumes access the attacker cannot obtain',
    lesson: 'If the reproduction needs a privileged role, the threat source cannot trigger it. Rebuild the PoC from an unprivileged account or drop the candidate.',
  },
  {
    id: 'seed-design-choice',
    title: 'Mechanism works as the team designed it; reporter disagrees with the design',
    keywords: ['design', 'choice', 'mechanism', 'intended', 'team', 'behaviour'],
    outcome: 'Closed — design choice',
    lesson: 'A design choice the docs describe is the specification. Disagreeing with it is a feature request, not a vulnerability.',
  },
];

function loadState() {
  try {
    const s = JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
    if (!Array.isArray(s.queue)) s.queue = [];
    if (!Array.isArray(s.verdicts)) s.verdicts = [];
    return s;
  } catch {
    return { queue: [], verdicts: [] };
  }
}
function saveState(s) {
  const tmp = STATE_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(s, null, 2));
  fs.renameSync(tmp, STATE_FILE);
}

/* ------------------------------------------------------- definitional gate */
const SIGNALS = {
  documented: [
    'documented', 'intended behaviour', 'intended behavior', 'by design',
    'whitepaper states', 'docs state', 'documentation states', 'as designed',
    'expected behaviour', 'expected behavior', 'specification describes',
    'according to the docs', 'according to the documentation',
  ],
  privileged: [
    'privileged role', 'impersonat', 'assume the attacker has', 'with mint role',
    'with the mint role', 'admin key', 'compromised owner', 'using the owner account',
    'as the admin', 'attacker controls the admin', 'attacker is the admin',
    'requires the attacker to be', 'must already control',
  ],
  reachability: [
    'anyone can', 'unauthorized', 'unauthorised', 'without permission',
    'unprivileged', 'publicly callable', 'any user can', 'any account can',
  ],
  defect: [
    'overflow', 'underflow', 'reentrancy', 're-entrancy', 'missing check',
    'no access control', 'anyone can', 'unauthorized', 'unauthorised', 'bypass',
    'deviates from', 'contrary to the documentation', 'contrary to the docs',
    'inconsistent with', 'spec says', 'documentation says the opposite',
    'fails to check', 'does not check', 'does not validate', 'race condition',
    'unprivileged', 'without permission', 'publicly callable',
  ],
  scope: ['out of scope', 'not in scope', 'different chain', 'not listed in the scope'],
};

/* Signal matching is word-boundary aware ("undocumented" must not match
 * "documented"), clause-scoped for negation (a privileged/documented phrase
 * inside a negated clause — "does not require impersonating…" — is not a
 * signal), and provenance-aware: defect/reachability/privileged signals may
 * only come from the observation (title + description); the documentation
 * excerpt is the comparison baseline, never defect evidence. */
function escapeRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }
function phraseRe(p) {
  if (p === 'impersonat') return /\bimpersonat\w*/i;
  const body = p.split(/\s+/).map(escapeRe).join('\\s+');
  return new RegExp('\\b' + body + '(?![a-z0-9])', 'i');
}
const NEGATED = /\b(not|no|never|hardly|barely|scarcely|cannot|can't|cant|does not|doesn't|do not|don't|isn't|aren't|wasn't|weren't)\b/i;
const CLAUSE_NEGATORS = /\b(nowhere|absent)\b/i;
function clausesOf(text) {
  return String(text || '').split(/[.;,\n]+/).map((c) => c.trim()).filter(Boolean);
}
/* A signal counts as negated only when a negator precedes it inside its
 * clause ("does not require impersonating…" negates the phrase after it;
 * "impersonates the admin and does not need…" does not), or when the clause
 * carries a clause-wide negator ("documented nowhere"). */
function findSignals(text, list, { skipNegated = false } = {}) {
  const hits = [];
  let carryNeg = false;
  for (const clause of clausesOf(text)) {
    const clauseWide = skipNegated && CLAUSE_NEGATORS.test(clause);
    /* Meta-discussion about a phrase is not the phrase: when a signal phrase
     * is the subject of "…is not how this works", the sentence discusses the
     * premise instead of using it. Suppression requires the phrase to precede
     * the pattern with only a short noun phrase between ("impersonating the
     * admin is not how…") and no relative pronoun — "works by impersonating
     * the admin, which is not how the system was designed" still counts. */
    const metaM = skipNegated ? /\bis\s?n(o|')t how\b|\bnot how this\b|\bnot the way\b/i.exec(clause) : null;
    const negStarts = [];
    if (skipNegated) {
      const re = new RegExp(NEGATED.source, 'gi');
      let m;
      while ((m = re.exec(clause))) negStarts.push(m.index);
    }
    /* A clause that opens with a subject starts a new assertion: a dangling
     * negator from the previous clause does not govern it ("this is not an
     * error, it is documented…" — the "not" negates "error", nothing else). */
    const newAssertion = /^(it|this|that|the|a|an|he|she|they|we|i|there)\b/i.test(clause);
    const effCarry = carryNeg && !newAssertion;
    for (const p of list) {
      const m = phraseRe(p).exec(clause);
      if (!m) continue;
      const gap = metaM && m.index < metaM.index ? clause.slice(m.index + m[0].length, metaM.index) : null;
      const meta = !!gap && gap.trim().split(/\s+/).filter(Boolean).length <= 4 && !/\b(which|that|who)\b/i.test(gap) && !gap.includes(',');
      if (skipNegated && (clauseWide || meta || effCarry || negStarts.some((i) => i < m.index))) continue;
      if (!hits.includes(p)) hits.push(p);
    }
    /* A negator with nothing after it to negate ("this is not, as the docs
     * state, documented…") carries forward until a clause actually contains
     * a signal phrase for it to govern, or a new assertion begins. */
    const hasSignal = list.some((p) => phraseRe(p).test(clause));
    carryNeg = skipNegated && !hasSignal && !newAssertion && (carryNeg || negStarts.length > 0);
  }
  return hits;
}

function stem(w) {
  if (w.length > 5 && w.endsWith('ing')) return w.slice(0, -3);
  if (w.length > 5 && w.endsWith('ed')) {
    let s = w.slice(0, -2);
    if (s.length > 3 && s[s.length - 1] === s[s.length - 2] && !'aeiou'.includes(s[s.length - 1])) s = s.slice(0, -1);
    return s;
  }
  if (w.length > 4 && w.endsWith('s')) return w.slice(0, -1);
  return w;
}
function tokens(text) {
  return new Set(
    text.toLowerCase().replace(/[^a-z0-9 ]/g, ' ').split(/\s+/).filter((w) => w.length >= 3).map(stem)
  );
}
function memoryMatch(candidateText) {
  const ct = tokens(candidateText);
  let best = null;
  for (const p of SEED_PATTERNS) {
    const pk = new Set(p.keywords.map(stem));
    const inter = [...pk].filter((k) => ct.has(k)).length;
    const score = inter / Math.max(pk.size, 1);
    if (!best || score > best.score) best = { pattern: p, score: Math.round(score * 100) / 100 };
  }
  return best && best.score >= 0.3 ? best : null;
}

const DEVIATION = ['deviates from', 'contrary to the documentation', 'contrary to the docs', 'inconsistent with', 'spec says', 'documentation says the opposite'];

function triage({ program, title, description, docs }) {
  const observation = `${title}\n${description}`;
  const docsText = docs || '';
  const text = `${observation}\n${docsText}`;
  const found = {
    documented: findSignals(text, SIGNALS.documented, { skipNegated: true }),
    privileged: findSignals(observation, SIGNALS.privileged, { skipNegated: true }),
    defect: findSignals(observation, SIGNALS.defect),
    scope: findSignals(text, SIGNALS.scope, { skipNegated: true }),
  };
  found.reachability = findSignals(observation, SIGNALS.reachability);
  /* A baseline must be pertinent, not merely present: the excerpt must share
   * substantive vocabulary with the observation — signal words and generic
   * words do not count, so echoing the candidate's own defect words back as
   * "docs" is not a baseline — or the observation must carry an explicit
   * deviation claim. */
  const obsTokens = tokens(observation);
  const docTokens = tokens(docsText);
  const SIGNAL_WORDS = new Set(Object.values(SIGNALS).flat().flatMap((p) => p.split(/\s+/)).map(stem));
  const GENERIC = new Set(['can', 'the', 'and', 'for', 'with', 'that', 'this', 'from', 'are', 'was', 'were', 'will', 'would', 'should', 'only', 'any', 'all', 'each', 'per', 'via', 'into', 'over', 'when', 'then', 'than']);
  const overlap = [...docTokens].filter((t) => obsTokens.has(t) && !SIGNAL_WORDS.has(t) && !GENERIC.has(t)).length;
  /* Pertinence is commitment-shaped (round 4): shared vocabulary alone is
   * not a baseline — the excerpt must contain a commitment clause (a modal,
   * limit, check or permission statement: must / shall / only / capped /
   * requires / checks / authorised …). Vocabulary shared with that clause
   * counts even when it is a domain word like "mint": the clause is the
   * promise the observation can violate. Neutral topical prose ("accepts
   * deposits; withdrawals are queued") promises nothing and baselines
   * nothing. */
  const COMMIT = /\b(must|shall|only|requir\w*|cap|capped|limit\w*|maximum|never|always|guarantee\w*|enforc\w*|verif\w*|authori[sz]\w*|permiss\w*|restrict\w*|ensur\w*|check\w*)\b/i;
  /* Property-matching (round 6): a commitment clause must do more than
   * contain a modal — a control verb must govern the shared nouns (check /
   * verify / require / enforce / restrict / limit / cap / validate /
   * authorise / ensure / exceed / reject / deny / confirm / match / sign /
   * approve), or the clause must carry an explicit restriction shape
   * ("only …", "must be the …"). "The admin role must rotate keys" and
   * "the user balance must be shown" promise nothing about any property
   * the gate can test, so they baseline nothing. */
  const CONTROL_PREFIXES = ['check', 'verif', 'requir', 'enforc', 'restrict', 'limit', 'cap', 'validat', 'author', 'ensur', 'exceed', 'reject', 'deny', 'confirm', 'match', 'sign', 'approv'];
  const hasControl = (c) => [...tokens(c)].some((t) => CONTROL_PREFIXES.some((p) => t.startsWith(p)));
  const qualifies = (c) => hasControl(c) ||
    (/\bonly\b/i.test(c) && /\b(may|can|shall|must|authori\w*|permitt\w*|allow\w*)\b/i.test(c)) ||
    /\b(must|shall)\s+be\s+the\b/i.test(c);
  /* A negated commitment is the absence of a promise, not a promise. The
   * test is structural, not a phrase list: a negator that precedes the
   * clause's control token negates the commitment ("there is no hard cap",
   * "not subject to any cap", "the cap is not enforced") — unless the
   * negator directly follows a modal, where it governs the action instead
   * ("must not exceed the cap" is a real limit). */
  const NEG_WORDS = new Set(['not', 'no', 'never', 'without', 'nowhere', 'cannot', "can't", 'cant']);
  const MODALS = new Set(['must', 'shall', 'can', 'may', 'will', 'should', 'could']);
  function negatedCommitment(c) {
    const words = c.toLowerCase().replace(/[^a-z0-9' ]/g, ' ').split(/\s+/).filter(Boolean);
    if (words.some((w) => w.startsWith('unlimit') || w.startsWith('uncap'))) return true;
    /* Clause-wide negators negate wherever they stand: "the mint limit is
     * enforced nowhere in the contract" trails the control token and still
     * promises its absence. */
    if (CLAUSE_NEGATORS.test(c)) return true;
    const stems = words.map(stem);
    const isCtrl = (s) => CONTROL_PREFIXES.some((p) => s.startsWith(p));
    if (!stems.some(isCtrl)) return false;
    return words.some((w, i) => NEG_WORDS.has(w) && !MODALS.has(words[i - 1] || '') && !(w === 'not' && words[i + 1] === 'only') &&
      stems.some((s, j) => j > i && isCtrl(s)));
  }
  const commitClauses = clausesOf(docsText).filter((c) => COMMIT.test(c) && qualifies(c) && !negatedCommitment(c));
  /* The overlap must live inside a commitment clause (round 5): vocabulary
   * elsewhere in the excerpt plus a stray commitment somewhere is not a
   * baseline. The gate's own verdict verbs ("check", "missing", "bypass",
   * "documented"…) do not count as shared vocabulary even inside the
   * clause; domain nouns do — including ones that coincidentally appear
   * inside a signal phrase ("mint" in "with mint role", "caller", "cap"). */
  const SIGNAL_VERBS = new Set(['check', 'missing', 'fails', 'bypass', 'overflow', 'underflow', 'reentrancy', 'impersonating', 'assume', 'documented', 'intended', 'unauthorized', 'unauthorised', 'unprivileged', 'deviates', 'inconsistent', 'contrary'].map(stem));
  /* The strong form only (round 7): ≥2 distinct shared substantive tokens
   * inside ONE qualifying clause, with at least one of them governed by the
   * clause's control verb — within three content tokens on either side of
   * it ("minting is capped", "checks the caller balance"). Cross-clause
   * aggregation was tried in v3.6 and dropped: it let two unrelated clauses
   * contribute one noun each, and even counted a single noun twice. A
   * promise split across clauses now FLAGs and asks for a fuller excerpt —
   * the fail-safe direction. Restriction shapes ("only…", "must be the…")
   * carry their governance in the shape itself and waive the window test. */
  const AUX = new Set(['be', 'been', 'is', 'are', 'was', 'were', 'has', 'have', 'had', 'do', 'does', 'did', 'it', 'its', 'this', 'that', 'these', 'those', 'and', 'or', 'as', 'at', 'of', 'to', 'in', 'on', 'for', 'by', 'with', 'from', 'any', 'all', 'each', 'every', 'not', 'no', 'never']);
  function governedOverlap(c, sharedSet) {
    const words = c.toLowerCase().replace(/[^a-z0-9' ]/g, ' ').split(/\s+/).filter(Boolean);
    const content = words.map(stem).filter((s, i) => s.length >= 3 && !GENERIC.has(s) && !AUX.has(words[i]) && !MODALS.has(words[i]));
    const ctrlAt = content.map((s, ci) => (CONTROL_PREFIXES.some((p) => s.startsWith(p)) ? ci : -1)).filter((ci) => ci >= 0);
    if (!ctrlAt.length) return 0;
    const near = new Set();
    content.forEach((s, ci) => { if (sharedSet.has(s) && ctrlAt.some((cp) => Math.abs(ci - cp) <= 3)) near.add(s); });
    return near.size;
  }
  const commitOverlap = commitClauses.map((c) => {
    const sharedSet = new Set([...tokens(c)].filter((t) => obsTokens.has(t) && !SIGNAL_VERBS.has(t) && !GENERIC.has(t)));
    if (!hasControl(c)) return sharedSet.size;
    return governedOverlap(c, sharedSet) > 0 ? sharedSet.size : 0;
  });
  const hasBaseline = found.defect.some((s) => DEVIATION.includes(s)) ||
    (docTokens.size >= 3 && commitOverlap.some((n) => n >= 2));
  const reasons = [];
  let verdict, score;

  if (found.scope.length) {
    verdict = 'REJECT — OUT OF SCOPE';
    score = 5;
    reasons.push(`Scope signal found: "${found.scope[0]}". A finding outside the structured scope risks an out-of-scope closure regardless of substance.`);
  } else if (found.privileged.length && found.reachability.length === 0) {
    verdict = 'REJECT — INVALID POC PREMISE';
    score = 10;
    reasons.push(`Privileged-access signal found: "${found.privileged[0]}". A vulnerability must be exploitable or triggerable by a threat source (NIST); a PoC that assumes a privileged role proves nothing about an unprivileged attacker.`);
  } else if (found.documented.length && found.defect.length === 0) {
    verdict = 'REJECT — NOT A BUG';
    score = 15;
    reasons.push(`Documented-behaviour signal found: "${found.documented[0]}", and no defect signal contradicts the documentation. A bug is a failure to meet requirements or specifications (ISO/IEC/IEEE 24765); behaviour that matches its own documentation is not a bug, however real its impact.`);
  } else if (found.defect.length >= 2 && hasBaseline) {
    verdict = 'PASS — TO POC GATE';
    score = Math.min(92, 62 + found.defect.length * 8);
    reasons.push(`Defect signals found (${found.defect.length}): ${found.defect.map((s) => `"${s}"`).join(', ')}. The candidate is defect-shaped: behaviour appears to deviate from specification and be reachable by an unprivileged threat source. Next step is a local/fork PoC with controls — never a live-network exploit.`);
  } else if (found.defect.length >= 2) {
    verdict = 'FLAG — NO SPEC BASELINE';
    score = 45;
    reasons.push(`Defect-sounding signals found (${found.defect.length}): ${found.defect.map((s) => `"${s}"`).join(', ')} — but no pertinent specification baseline was provided. A bug is a failure to meet a specification (ISO/IEC/IEEE 24765); without the spec text it supposedly deviates from (an excerpt that shares no vocabulary with the observation does not count), or an explicit deviation claim, defect vocabulary alone cannot PASS this gate. Paste the documentation excerpt.`);
  } else if (found.defect.length === 1) {
    verdict = 'FLAG — NEEDS MORE EVIDENCE';
    score = 45;
    reasons.push(`One defect signal found: "${found.defect[0]}", but a single signal does not establish a deviation from specification. Add the spec text it deviates from, or a second independent signal.`);
  } else {
    verdict = 'FLAG — INSUFFICIENT EVIDENCE';
    score = 30;
    reasons.push('No defect, documented-behaviour, privileged-access, or scope signals found. The gate cannot classify this candidate from the text provided; paste the relevant documentation excerpt and describe exactly which requirement the behaviour fails.');
  }
  if (found.documented.length && found.defect.length) {
    reasons.push(`Note: documented-behaviour signals (${found.documented.map((s) => `"${s}"`).join(', ')}) compete with the defect signals. The deciding question is whether the code deviates from what the documentation actually promises — quote both, side by side.`);
  }
  if (found.privileged.length && found.reachability.length) {
    reasons.push(`Note: privileged-role phrases (${found.privileged.map((s) => `"${s}"`).join(', ')}) appear alongside unprivileged-reachability signals. The gate credits the reachability claim, but the PoC must be re-run from a fully unprivileged account before filing — if it only works with the role, this verdict collapses to REJECT — INVALID POC PREMISE.`);
  }

  const memory = memoryMatch(text);
  if (memory) {
    reasons.push(`Pattern memory hit (${Math.round(memory.score * 100)}% keyword overlap) — "${memory.pattern.title}" → ${memory.pattern.outcome}. Lesson: ${memory.pattern.lesson}`);
  }
  if (verdict.startsWith('PASS') && memory && /known issue/i.test(memory.pattern.outcome) && memory.score >= 0.75 && !docsText.trim()) {
    verdict = 'FLAG — MATCHES KNOWN-ISSUE PATTERN';
    score = 45;
    reasons.push('Demoted from PASS: the candidate strongly matches a pattern that a real program closed as a known issue, and no documentation excerpt was provided to distinguish it. Check the program known-issue list and paste the spec excerpt before this can PASS.');
  }

  return {
    id: 'v_' + Date.now().toString(36),
    at: new Date().toISOString(),
    program: program || '(unnamed program)',
    title,
    verdict,
    score,
    signals: found,
    reasons,
    memory: memory ? { title: memory.pattern.title, outcome: memory.pattern.outcome, score: memory.score } : null,
  };
}

function reportMarkdown(v, input) {
  return [
    `# Triage report — ${v.program}`,
    ``,
    `Candidate: ${v.title}`,
    `Date: ${v.at}`,
    `Verdict: **${v.verdict}** (gate score ${v.score}/100)`,
    ``,
    `## Candidate as submitted`,
    ``,
    input.description || '',
    input.docs ? `\nDocumentation excerpt:\n\n${input.docs}\n` : '',
    `## Gate reasoning`,
    ``,
    ...v.reasons.map((r) => `- ${r}`),
    ``,
    `## Signals`,
    ``,
    `- documented: ${v.signals.documented.join(', ') || 'none'}`,
    `- privileged: ${v.signals.privileged.join(', ') || 'none'}`,
    `- defect: ${v.signals.defect.join(', ') || 'none'}`,
    `- scope: ${v.signals.scope.join(', ') || 'none'}`,
    ``,
    `Generated by QueueKeeper, a personal agent living on a Fly.io Sprite.`,
    `Gate definitions: bug = failure to meet requirements/specifications (ISO/IEC/IEEE 24765);`,
    `vulnerability = weakness exploitable or triggerable by a threat source (NIST).`,
    ``,
  ].join('\n');
}

/* ------------------------------------------------------------- connectors */
async function gatewayList() {
  const r = await fetch(`${GATEWAY}/list`);
  if (!r.ok) throw new Error(`gateway list HTTP ${r.status}`);
  return r.json();
}
async function connectorStatus() {
  try {
    const g = await gatewayList();
    return {
      ok: true,
      available: (g.available || []).length,
      connected: (g.connections || []).map((c) => ({
        provider: c.provider,
        id: c.id,
        name: c.provider_account_name || c.display_name || c.provider,
        gateway_base_url: c.gateway_base_url || `${GATEWAY}/${c.provider}/${c.id}`,
      })),
    };
  } catch (e) {
    return { ok: false, error: String(e), available: 0, connected: [] };
  }
}
function findConnection(status, provider) {
  return status.connected.find((c) => c.provider === provider) || null;
}

/* Optional LLM narrative through the OpenRouter connector (managed).
 * The gate verdict never depends on this; it only narrates. If the
 * connection has no prepaid credit, the gateway error is surfaced as-is. */
async function llmNarrate(verdictObj) {
  const status = await connectorStatus();
  const conn = findConnection(status, 'openrouter');
  if (!conn) return { ok: false, error: 'No OpenRouter connector is connected to this Sprite yet.' };
  const prompt =
    `You are narrating a bug-bounty triage verdict for the hunter who owns this agent. ` +
    `In 3 short sentences, explain this verdict and the single most important next action. ` +
    `Do not change the verdict.\n\nVerdict: ${verdictObj.verdict} (score ${verdictObj.score}/100)\n` +
    `Program: ${verdictObj.program}\nCandidate: ${verdictObj.title}\nReasons:\n- ${verdictObj.reasons.join('\n- ')}`;
  const r = await fetchWithTimeout(`${conn.gateway_base_url}/v1/chat/completions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      model: 'openai/gpt-4o-mini',
      messages: [{ role: 'user', content: prompt }],
      max_tokens: 220,
    }),
  }, 20000);
  const body = await r.json().catch(() => ({}));
  if (!r.ok) return { ok: false, status: r.status, error: JSON.stringify(body).slice(0, 500) };
  const text = body.choices?.[0]?.message?.content || '';
  return { ok: true, text };
}

async function fetchWithTimeout(url, opts = {}, ms = 10000) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), ms);
  try { return await fetch(url, { ...opts, signal: ctl.signal }); }
  finally { clearTimeout(t); }
}

/* SSRF guard for the public fetch endpoint: http/https only, and no
 * loopback / private / link-local hostnames. (Hostname check only — it does
 * not pin DNS, so it is a guardrail, not a proof.) */
function assertPublicUrl(raw) {
  const u = new URL(raw);
  if (!/^https?:$/.test(u.protocol)) throw new Error('only http/https URLs are fetched');
  /* Normalise before judging: URL.hostname keeps IPv6 brackets ("[::1]")
   * and a trailing dot defeats naive localhost equality. */
  const h = u.hostname.toLowerCase().replace(/^\[/, '').replace(/\]$/, '').replace(/\.$/, '');
  const priv = h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') ||
    h === 'localhost.localdomain' || h.endsWith('.localdomain') || h.endsWith('.home.arpa') || h.endsWith('.internal') ||
    h === '::1' || h === '::' ||
    h.startsWith('::ffff:') || /^fe[89ab]/.test(h) || /^f[cd]/.test(h) ||
    /^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(h) || /^169\.254\./.test(h) || /^0\./.test(h) ||
    /^(?:0x[0-9a-f]+|\d+)$/.test(h);
  if (priv) throw new Error('private, loopback, or link-local addresses are not fetched');
  return u.href;
}

function isPrivateIP(ip) {
  const h = String(ip).toLowerCase();
  if (h.includes(':')) {
    return h === '::1' || h === '::' || h.startsWith('::ffff:') || /^fe[89ab]/.test(h) || /^f[cd]/.test(h);
  }
  const p = h.split('.').map(Number);
  if (p.length !== 4 || p.some(Number.isNaN)) return true;
  const [a, b] = p;
  return a === 127 || a === 10 || a === 0 || a >= 240 ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127) || (a === 198 && (b === 18 || b === 19)) || (a === 192 && b === 0);
}

/* Hostname rules alone keep missing forms (round 2: IPv6 brackets; round 3:
 * *.localhost), so the resolved addresses are checked too. The fetch still
 * connects by hostname, so a DNS-rebinding window remains — acknowledged,
 * not hidden. */
async function assertFetchable(raw) {
  const href = assertPublicUrl(raw);
  const host = new URL(href).hostname.replace(/^\[/, '').replace(/\]$/, '');
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(':')) {
    if (isPrivateIP(host)) throw new Error('private, loopback, or link-local addresses are not fetched');
    return href;
  }
  const addrs = await dns.promises.lookup(host, { all: true }).catch(() => []);
  if (addrs.some((a) => isPrivateIP(a.address))) {
    throw new Error('host resolves to a private, loopback, or link-local address');
  }
  return href;
}

/* Program-page extraction: Tavily connector when connected, else direct. */
async function fetchProgram(url) {
  const target = await assertFetchable(url);
  const status = await connectorStatus();
  const tavily = findConnection(status, 'tavily');
  if (tavily) {
    const r = await fetchWithTimeout(`${tavily.gateway_base_url}/extract`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ urls: [target] }),
    });
    if (!r.ok) throw new Error(`tavily connector HTTP ${r.status}`);
    const body = await r.json();
    const content = body.results?.[0]?.raw_content || '';
    return { via: 'tavily connector', text: content.slice(0, 6000) };
  }
  const r = await fetchWithTimeout(target, { headers: { 'User-Agent': 'QueueKeeper/1.0 (personal agent on a Fly.io Sprite)' }, redirect: 'manual' });
  if (r.status >= 300 && r.status < 400) throw new Error(`redirect (HTTP ${r.status}) not followed — provide the final URL`);
  if (!r.ok) throw new Error(`fetch HTTP ${r.status}`);
  const html = await r.text();
  const text = html.replace(/<script[\s\S]*?<\/script>/g, ' ').replace(/<style[\s\S]*?<\/style>/g, ' ')
    .replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
  return { via: 'direct fetch (no Tavily connector connected)', text: text.slice(0, 6000) };
}

/* ------------------------------------------------------------------- http */
function send(res, code, type, body) {
  res.writeHead(code, { 'Content-Type': type });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve) => {
    let b = '';
    req.on('data', (c) => { b += c; if (b.length > 1_000_000) req.destroy(); });
    req.on('end', () => { try { resolve(JSON.parse(b || '{}')); } catch { resolve({}); } });
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  try {
    if (req.method === 'GET' && url.pathname === '/') {
      return send(res, 200, 'text/html; charset=utf-8', UI);
    }
    if (req.method === 'GET' && url.pathname === '/api/connectors') {
      return send(res, 200, 'application/json', JSON.stringify(await connectorStatus()));
    }
    if (req.method === 'GET' && url.pathname === '/api/state') {
      return send(res, 200, 'application/json', JSON.stringify(loadState()));
    }
    if (req.method === 'GET' && url.pathname === '/api/patterns') {
      return send(res, 200, 'application/json', JSON.stringify(SEED_PATTERNS));
    }
    if (req.method === 'POST' && url.pathname === '/api/fetch-program') {
      const { url: target } = await readBody(req);
      if (!target) return send(res, 400, 'application/json', JSON.stringify({ error: 'url required' }));
      return send(res, 200, 'application/json', JSON.stringify(await fetchProgram(target)));
    }
    if (req.method === 'POST' && url.pathname === '/api/triage') {
      const input = await readBody(req);
      if (!input.title || !input.description) {
        return send(res, 400, 'application/json', JSON.stringify({ error: 'title and description required' }));
      }
      const v = triage(input);
      const state = loadState();
      state.verdicts.unshift(v);
      state.verdicts = state.verdicts.slice(0, 50);
      saveState(state);
      const fname = `${v.at.slice(0, 10)}-${v.id}.md`;
      fs.writeFileSync(path.join(REPORTS_DIR, fname), reportMarkdown(v, input));
      try {
        const files = fs.readdirSync(REPORTS_DIR)
          .map((f) => ({ f, m: fs.statSync(path.join(REPORTS_DIR, f)).mtimeMs }))
          .sort((a, b) => a.m - b.m);
        while (files.length > 100) fs.unlinkSync(path.join(REPORTS_DIR, files.shift().f));
      } catch { /* pruning is best-effort */ }
      return send(res, 200, 'application/json', JSON.stringify({ verdict: v, report: fname }));
    }
    if (req.method === 'POST' && url.pathname === '/api/narrate') {
      const { id } = await readBody(req);
      const v = loadState().verdicts.find((x) => x.id === id);
      if (!v) return send(res, 404, 'application/json', JSON.stringify({ error: 'verdict not found' }));
      return send(res, 200, 'application/json', JSON.stringify(await llmNarrate(v)));
    }
    if (req.method === 'POST' && url.pathname === '/api/queue') {
      const input = await readBody(req);
      const state = loadState();
      const item = {
        id: 'q_' + Date.now().toString(36),
        program: input.program || '(unnamed)',
        url: input.url || '',
        status: input.status || 'queued',
        added: new Date().toISOString(),
      };
      state.queue.unshift(item);
      saveState(state);
      return send(res, 200, 'application/json', JSON.stringify(item));
    }
    if (req.method === 'POST' && url.pathname === '/api/queue/status') {
      const { id, status } = await readBody(req);
      const state = loadState();
      const item = state.queue.find((q) => q.id === id);
      if (!item) return send(res, 404, 'application/json', JSON.stringify({ error: 'not found' }));
      item.status = status;
      saveState(state);
      return send(res, 200, 'application/json', JSON.stringify(item));
    }
    if (req.method === 'GET' && url.pathname.startsWith('/reports/')) {
      const f = path.basename(url.pathname);
      const full = path.join(REPORTS_DIR, f);
      if (!fs.existsSync(full)) return send(res, 404, 'text/plain', 'not found');
      return send(res, 200, 'text/markdown; charset=utf-8', fs.readFileSync(full, 'utf8'));
    }
    if (req.method === 'GET' && url.pathname === '/health') {
      return send(res, 200, 'application/json', JSON.stringify({ ok: true, agent: 'QueueKeeper', host: 'Fly.io Sprite' }));
    }
    return send(res, 404, 'text/plain', 'not found');
  } catch (e) {
    return send(res, 500, 'application/json', JSON.stringify({ error: String(e) }));
  }
});

/* --------------------------------------------------------------------- ui */
const UI = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>QueueKeeper — bounty triage agent on a Sprite</title>
<style>
:root{color-scheme:dark}
body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;margin:0;padding:24px;max-width:980px;margin-inline:auto}
h1{font-size:26px;margin:0 0 4px} .sub{color:#8b949e;margin:0 0 18px}
.card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px;margin:14px 0}
.chip{display:inline-block;border:1px solid #30363d;border-radius:999px;padding:2px 10px;margin:2px;font-size:12px;color:#c9d1d9}
.chip.on{border-color:#238636;color:#3fb950}.chip.off{border-color:#9e6a03;color:#d29922}
label{display:block;font-size:13px;color:#8b949e;margin:10px 0 4px}
input,textarea,select{width:100%;box-sizing:border-box;background:#0d1117;border:1px solid #30363d;border-radius:6px;color:#e6edf3;padding:8px}
textarea{min-height:84px}
button{background:#238636;color:#fff;border:0;border-radius:6px;padding:9px 16px;cursor:pointer;font-weight:600}
button.alt{background:#21262d;border:1px solid #30363d;color:#e6edf3}
.verdict{font-size:20px;font-weight:700}.score{color:#d29922}
.pass{color:#3fb950}.reject{color:#f85149}.flag{color:#d29922}
li{margin:5px 0} .small{font-size:12px;color:#8b949e}
.row{display:flex;gap:8px;flex-wrap:wrap}.row>*{flex:1}
pre{white-space:pre-wrap;background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:10px;font-size:12px}
</style></head><body>
<h1>🛡️ QueueKeeper</h1>
<p class="sub">A personal bug-bounty triage agent living on a Fly.io Sprite. It works a program queue one surface at a time, applies the definitional gate <i>before</i> the duplicate check — and refuses to call documented behaviour a bug.</p>
<p class="small">Built for Fly.io Hacksgiving 2026 · <a href="https://github.com/jalesfevas/hacksgiving-queuekeeper" target="_blank">Code on GitHub</a></p>
<div class="card"><b>Sprite status</b><div id="conn"><span class="chip on">Sprite live</span><span class="chip on">OpenRouter (managed connector) connected · $0 balance</span><span class="chip">live connector status loading…</span></div>
<p class="small">Zero API keys live on this box. Connectors are discovered live through the Sprites gateway; the agent adapts to whichever are connected.</p></div>

<div class="card"><h3 style="margin-top:0">⚡ Try it in 30 seconds</h3>
<p class="small">No typing needed — each button fills the triage form below with a real-shaped candidate and runs the gate.</p>
<p><button id="demo1">Demo 1 — documented behaviour (expect REJECT)</button> <button class="alt" id="demo2">Demo 2 — real defect (expect PASS)</button></p>
<p class="small">Expected outcomes — <span class="reject"><b>Demo 1: REJECT — NOT A BUG 15/100</b></span> (the behaviour matches its own whitepaper, so it fails the definition of a bug) · <span class="pass"><b>Demo 2: PASS — TO POC GATE 92/100</b></span> (no ownership check, against docs that promise owner-only withdrawal). Or paste your own candidate in the form below — the gate is deterministic and shows its reasoning.</p></div>

<div class="card"><h3 style="margin-top:0">Triage a candidate</h3>
<label>Program</label><input id="program" placeholder="e.g. Example Protocol — Immunefi">
<label>Program page URL (optional — fetch its text)</label>
<div class="row"><input id="purl" placeholder="https://…"><button class="alt" id="fetchBtn" style="flex:0 0 auto">Fetch</button></div>
<div id="fetchNote" class="small"></div>
<label>Candidate title</label><input id="title" placeholder="e.g. Anyone can withdraw another user’s staking yield">
<label>What you observed (evidence, reproduction sketch)</label><textarea id="desc" placeholder="Describe the behaviour and how an unprivileged attacker triggers it…"></textarea>
<label>Documentation / spec excerpt (what the docs promise)</label><textarea id="docs" placeholder="Paste the relevant documentation or spec text…"></textarea>
<p><button id="triageBtn">Run the gate</button></p>
<div id="result"></div></div>

<div class="card"><h3 style="margin-top:0">Program queue</h3>
<div class="row"><input id="qprog" placeholder="Program name"><input id="qurl" placeholder="Program URL"></div>
<p><button class="alt" id="qadd">Add to queue</button></p>
<ul id="queue"></ul></div>

<div class="card"><h3 style="margin-top:0">Verdict history</h3><ul id="history"></ul></div>

<div class="card"><h3 style="margin-top:0">Pattern memory (seeded from real closures, anonymised)</h3><ul id="patterns"></ul></div>

<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function j(u,o){const r=await fetch(u,o);return r.json()}
function vclass(v){return v.startsWith('PASS')?'pass':v.startsWith('REJECT')?'reject':'flag'}
async function loadConn(){
  const c=await j('/api/connectors');
  if(!c.ok){$('conn').innerHTML='<span class="chip off">gateway unreachable: '+esc(c.error)+'</span>';return}
  let h='<span class="chip on">Sprite live</span><span class="chip">'+c.available+' connectors listed by gateway</span>';
  if(c.connected.length){c.connected.forEach(x=>{h+='<span class="chip on">'+esc(x.provider)+' connected</span>'})}
  else h+='<span class="chip off">no connector connected yet</span>';
  $('conn').innerHTML=h;
}
async function loadState(){
  const s=await j('/api/state');
  $('queue').innerHTML=s.queue.map(q=>'<li><b>'+esc(q.program)+'</b> — '+esc(q.status)+((q.url&&/^https?:\/\//i.test(q.url))?' · <a href="'+esc(q.url)+'" target="_blank" rel="noopener">program</a>':'')+
   ' <select data-q="'+q.id+'"><option>queued</option><option>research</option><option>sweep</option><option>gate</option><option>filed</option><option>closed</option></select></li>').join('')||'<li class="small">queue empty</li>';
  document.querySelectorAll('select[data-q]').forEach(sel=>{const item=s.queue.find(q=>q.id===sel.dataset.q);sel.value=item.status;
    sel.onchange=async()=>{await j('/api/queue/status',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:sel.dataset.q,status:sel.value})});loadState()}});
  $('history').innerHTML=s.verdicts.map(v=>'<li><span class="'+vclass(v.verdict)+'"><b>'+esc(v.verdict)+'</b></span> <span class="score">'+v.score+'/100</span> — '+esc(v.program)+': '+esc(v.title)+' <span class="small">('+v.at.slice(0,10)+')</span></li>').join('')||'<li class="small">no verdicts yet</li>';
}
async function loadPatterns(){
  const p=await j('/api/patterns');
  $('patterns').innerHTML=p.map(x=>'<li><b>'+esc(x.title)+'</b> → '+esc(x.outcome)+'<br><span class="small">'+esc(x.lesson)+'</span></li>').join('');
}
$('fetchBtn').onclick=async()=>{
  const url=$('purl').value.trim(); if(!url) return;
  $('fetchNote').textContent='fetching…';
  const r=await j('/api/fetch-program',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url})});
  if(r.error){$('fetchNote').textContent='error: '+r.error;return}
  $('docs').value=r.text.slice(0,3000);
  $('fetchNote').textContent='extracted via '+r.via+' — review the excerpt, keep only the lines that promise behaviour.';
};
async function runTriage(){
  const body={program:$('program').value,title:$('title').value,description:$('desc').value,docs:$('docs').value};
  const r=await j('/api/triage',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  if(r.error){$('result').innerHTML='<p class="reject">'+esc(r.error)+'</p>';return}
  const v=r.verdict;
  $('result').innerHTML='<p class="verdict '+vclass(v.verdict)+'">'+esc(v.verdict)+' <span class="score">'+v.score+'/100</span></p>'+
   '<ul>'+v.reasons.map(x=>'<li>'+esc(x)+'</li>').join('')+'</ul>'+
   '<p><a href="/reports/'+r.report+'">Download triage report (.md)</a> · <button class="alt" id="narrateBtn">Narrate via OpenRouter connector</button></p><div id="narrate"></div>';
  $('narrateBtn').onclick=async()=>{
    $('narrate').innerHTML='<span class="small">calling the connector…</span>';
    const n=await j('/api/narrate',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:v.id})});
    $('narrate').innerHTML=n.ok?'<pre>'+esc(n.text)+'</pre>':'<pre>The connector answered with an error, so no narration was produced — narration is optional, and the gate verdict above never depends on the LLM.\n\nConnector said: '+esc(n.error)+'</pre>';
  };
  loadState();
}
$('triageBtn').onclick=runTriage;
function fillDemo(program,title,description,docs){
  $('program').value=program;$('title').value=title;$('desc').value=description;$('docs').value=docs;
  runTriage();
}
$('demo1').onclick=()=>fillDemo('Demo Protocol — Immunefi','Fee rounding favours the protocol','The whitepaper states that fees round in favour of the protocol, and the code does exactly that. It is documented in the docs and works as designed.','Fees are rounded in favour of the protocol.');
$('demo2').onclick=()=>fillDemo('Demo Protocol — Immunefi','Anyone can withdraw another user\u2019s staking balance','The withdraw function does not check ownership. Anyone can call it without permission and drain another user balance. This deviates from the documentation.','Only the owner can withdraw their own balance.');
$('qadd').onclick=async()=>{
  await j('/api/queue',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({program:$('qprog').value,url:$('qurl').value})});
  $('qprog').value='';$('qurl').value='';loadState();
};
loadConn();loadState();loadPatterns();
</script></body></html>`;

server.listen(PORT, () => console.log(`QueueKeeper listening on ${PORT}`));
