import './style.css';
import {
  type Party,
  type SignResult,
  type PaillierKeyPair,
  type RangeProofAux,
  type RangeProof,
  type RangeVerdict,
  type MtaTrace,
  ORDER,
  RANGE_BOUND,
  mod,
  modPow,
  paillierKeygen,
  paillierEncrypt,
  paillierEncryptWithR,
  paillierDecrypt,
  scalarToPointHex,
  pointAddHex,
  sha256Bytes,
  sha256Hex,
  makeParty,
  gg20Sign,
  mtaTrace,
  verifySignature,
  randomScalar,
  setupRangeProofAux,
  proveRange,
  verifyRange
} from './gg20.ts';

const app = document.querySelector<HTMLDivElement>('#app');
if (!app) throw new Error('Missing #app');

type DkgState = {
  p1?: Party;
  p2?: Party;
  jointPub?: string; // X = X₁ + X₂
  selfCheck?: string;
  generating?: 'p1' | 'p2';
};

type SignState = {
  message: string;
  cheat: boolean;
  fakePoints: boolean;
  result?: SignResult;
  resultMessage?: string;
  verifyEcho?: string;
  // Whether the echoed verification actually succeeded. Kept separately from
  // `result.verified` because the echo re-verifies against the message box as
  // it reads *now* — edit the message after signing and the echo legitimately
  // reports false while the earlier run remains valid. The echo's styling must
  // follow its own computation, not the older run's.
  verifyEchoOk?: boolean;
  selfTest?: { pass: number; total: number; running: boolean };
};

// State for the standalone MtA step-through in Exhibit 4. `step` advances the
// reveal; `trace` holds a *real* MtA run (small readable numbers) so each step
// shows genuine intermediate values, never mock data.
type MtaState = {
  key?: PaillierKeyPair;
  trace?: MtaTrace;
  step: number; // 0 = not started, 1..5 = messages revealed
};

type ZkRun = { m: bigint; c: bigint; proof: RangeProof; verdict: RangeVerdict };

type ZkState = {
  pk?: PaillierKeyPair;
  aux?: RangeProofAux;
  generating?: boolean;
  honest?: ZkRun;
  malicious?: ZkRun;
};

const state: {
  paillierDemo: { keypair?: PaillierKeyPair; addOutput?: string; scalarOutput?: string };
  dkg: DkgState;
  sign: SignState;
  mta: MtaState;
  zk: ZkState;
} = {
  paillierDemo: {},
  dkg: {},
  sign: {
    message: 'Transfer 2.75 BTC to cold vault #7',
    cheat: false,
    fakePoints: false
  },
  mta: { step: 0 },
  zk: {}
};

// ---------- Formatting ----------

const tick = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 0));

const truncate = (v: string | bigint | undefined, chars = 42): string => {
  if (v === undefined) return '—';
  const s = typeof v === 'bigint' ? `0x${v.toString(16)}` : v;
  return s.length > chars ? `${s.slice(0, chars)}…` : s;
};

const esc = (s: string): string =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

const honesty = (real: string, simplified: string): string => `
  <details class="honesty">
    <summary>What's real / what's simplified</summary>
    <p><strong>Real:</strong> ${real}</p>
    <p><strong>Simplified:</strong> ${simplified}</p>
  </details>`;

// ---------- Notation glossary (newcomer on-ramp) ----------
// Plain-language gloss for every Greek/algebraic symbol used on the page. Used
// two ways: (1) inline via sym() as an accessible tooltip the first time a
// symbol appears, and (2) as a collapsible "symbols key" reference.
const GLOSSARY: ReadonlyArray<{ sym: string; name: string; gloss: string }> = [
  { sym: 'q', name: 'group order', gloss: 'the number of points on secp256k1 — every scalar lives in [0, q). Also written n in ECDSA formulas.' },
  { sym: 'G', name: 'generator point', gloss: 'the fixed base point of secp256k1; multiplying it by a scalar gives a public point.' },
  { sym: 'x', name: 'private key', gloss: 'the wallet signing key. In GG20 it is split as x = x₁ + x₂ and never assembled.' },
  { sym: 'k', name: 'nonce', gloss: 'a fresh random per-signature secret, split as k = k₁ + k₂. Reusing it leaks x.' },
  { sym: 'γ', name: 'gamma — blinding nonce', gloss: 'a second random value per party; its only job is to let GG20 invert k without ever forming k.' },
  { sym: 'Γ', name: 'Gamma = γ·G', gloss: 'the public commitment to γ. Broadcast so parties can jointly recover R.' },
  { sym: 'δ', name: 'delta = k·γ', gloss: 'the product of the two nonces. Revealed in the clear; used to compute R = δ⁻¹·Γ = k⁻¹·G.' },
  { sym: 'σ', name: 'sigma = k·x', gloss: 'the product of nonce and key, held as additive shares σ₁, σ₂. Never revealed.' },
  { sym: 'R', name: 'nonce point', gloss: 'the ECDSA nonce point; its x-coordinate becomes r. Here R = δ⁻¹·Γ = k⁻¹·G.' },
  { sym: 'r', name: 'r component', gloss: 'first half of the signature: the x-coordinate of R, reduced mod q.' },
  { sym: 's', name: 's component', gloss: 'second half of the signature, s = s₁ + s₂, computed without ever forming k or x.' },
  { sym: 'e', name: 'message hash', gloss: 'the hash of the message being signed, reduced mod q (H(m) in ECDSA).' },
  { sym: 'α / β', name: 'alpha / beta — MtA shares', gloss: 'the additive shares MtA produces: α + β = a·b, one held by each party.' },
  { sym: 'N', name: 'Paillier modulus', gloss: 'the public modulus of a party’s Paillier key; encryption works mod N².' },
  { sym: 'Ñ', name: 'auxiliary modulus', gloss: 'a second RSA modulus used only by the range proof’s Pedersen commitment.' },
  { sym: 'q³', name: 'range bound', gloss: 'the ceiling checked on response s₁, not an exact bound on the encrypted plaintext.' }
];

const GLOSSARY_INDEX: Record<string, { name: string; gloss: string }> = Object.fromEntries(
  GLOSSARY.map((g) => [g.sym, { name: g.name, gloss: g.gloss }])
);

const GLOSSARY_DESC_ID: Record<string, string> = Object.fromEntries(
  GLOSSARY.map((g, i) => [g.sym, `gloss-desc-${i}`])
);

/**
 * Off-screen descriptions for every glossed symbol, rendered once at the end of
 * the page and referenced by `aria-describedby`.
 *
 * This exists because `aria-label` DOES NOT WORK ON `<abbr>`. An `<abbr>` has no
 * ARIA role, so it maps to `generic`, and `aria-label` is prohibited on generic
 * — the browser discards it and the definition reached no screen reader at all,
 * despite the code comment that used to sit here claiming otherwise.
 * `aria-describedby` is a global attribute and is NOT prohibited, so the
 * description survives; it is announced on focus, which suits an element the
 * stylesheet already makes focusable.
 *
 * It lives outside every exhibit deliberately: the claims spec reads the inner
 * text of specific panels, and text injected into one of those regions would
 * change what those assertions see.
 */
const glossDescriptions = (): string => `
  <div class="sr-only">
    ${GLOSSARY.map(
      (g) => `<span id="${GLOSSARY_DESC_ID[g.sym]}">${esc(g.name)} — ${esc(g.gloss)}</span>`
    ).join('')}
  </div>`;

// Inline glossable symbol: renders text with a tooltip plus an accessible
// description so a newcomer can decode notation without leaving the page. `key`
// selects the gloss; `label` is what actually appears (defaults to the key).
const sym = (key: string, label = key): string => {
  const g = GLOSSARY_INDEX[key];
  if (!g) return esc(label);
  const title = `${g.name} — ${g.gloss}`;
  return `<abbr class="gloss" tabindex="0" title="${esc(title)}" aria-describedby="${GLOSSARY_DESC_ID[key]}">${esc(label)}</abbr>`;
};

const glossaryKey = (): string => `
  <details class="honesty glossary-key">
    <summary>Symbols key — tap any term to expand its plain-language meaning</summary>
    <dl class="gloss-list">
      ${GLOSSARY.map(
        (g) => `<div class="gloss-row"><dt>${esc(g.sym)}</dt><dd><strong>${esc(g.name)}.</strong> ${esc(g.gloss)}</dd></div>`
      ).join('')}
    </dl>
  </details>`;

// ---------- MtA step-through diagram ----------
// Reveals the five MtA messages one at a time over a real mtaTrace, so the
// multiplicative→additive conversion is *seen*, not described. Every number is
// genuine (see mtaTrace in gg20.ts). Steps:
//   1. P1 has a, P2 has b (two boxes, no arrow yet)
//   2. P1 → P2: encA = Enc(a)                    (locked box crosses the channel)
//   3. P2 computes encA^b · Enc(β′) = Enc(a·b+β′) using Exhibit 2's identities
//   4. P2 → P1: cReply; P1 decrypts → α = a·b+β′; P2 keeps β = −β′
//   5. Reveal: α + β = a·b — the multiplicative pair is now an additive pair
const mtaStepCaption = (step: number): string => {
  switch (step) {
    case 1:
      return 'Round 0 — P1 holds a secret <span class="mono-inline">a</span>, P2 holds a secret <span class="mono-inline">b</span>. Goal: each ends up with a share of a·b, revealing neither number.';
    case 2:
      return 'Message 1 (P1 → P2): P1 encrypts a under its own Paillier key and sends the locked box <span class="mono-inline">encA = Enc(a)</span>. P2 cannot open it.';
    case 3:
      return 'P2 works on the locked box: <span class="mono-inline">encA<sup>b</sup>·Enc(β′)</span>. By Exhibit 2’s two identities this equals <span class="mono-inline">Enc(a·b + β′)</span> — P2 chose a private blind β′ and never saw a.';
    case 4:
      return 'Message 2 (P2 → P1): P2 returns that ciphertext. P1 decrypts to get <span class="mono-inline">α = a·b + β′</span>. P2 keeps <span class="mono-inline">β = −β′</span>. Neither share alone reveals a, b, or a·b.';
    case 5:
      return 'The reveal: <strong>α + β = (a·b + β′) + (−β′) = a·b</strong>. The multiplicative secret a·b is now an additive split across the two parties — that is MtA.';
    default:
      return 'Press <em>Load an MtA example</em> to run a real conversion, then step through it.';
  }
};

const renderMtaDiagram = (m: MtaState): string => {
  const t = m.trace;
  const show = (n: number): boolean => Boolean(t) && m.step >= n;
  const box = (label: string, cls: string): string => `<span class="mta-box ${cls}">${label}</span>`;
  const p1 =
    t && m.step >= 1
      ? `${box(`a = ${t.a}`, 'secret')}${show(4) ? box(`α = ${t.alpha} <span class="mta-note">= a·b + β′</span>`, 'share') : ''}`
      : '<span class="mta-empty">—</span>';
  const p2 =
    t && m.step >= 1
      ? `${box(`b = ${t.b}`, 'secret')}${show(3) ? box(`β′ = ${t.blind} <span class="mta-note">private blind</span>`, 'blind') : ''}${show(4) ? box(`β = −β′ = ${t.beta}`, 'share') : ''}`
      : '<span class="mta-empty">—</span>';
  const channel = t
    ? `
      ${show(2) ? `<div class="mta-msg to-p2"><span class="mta-arrow" aria-hidden="true">→</span> Enc(a) = ${truncate(t.encA, 18)}</div>` : ''}
      ${show(3) ? `<div class="mta-op">P2 computes Enc(a)<sup>b</sup>·Enc(β′) = Enc(a·b+β′)</div>` : ''}
      ${show(4) ? `<div class="mta-msg to-p1"><span class="mta-arrow" aria-hidden="true">←</span> Enc(a·b+β′) = ${truncate(t.cReply, 18)}</div>` : ''}`
    : '';
  const reveal =
    t && m.step >= 5
      ? `<p class="mono ${t.check ? 'ok' : 'danger'} mta-reveal">α + β = ${mod(t.alpha + t.beta, ORDER)} = a·b = ${t.product} → ${t.check ? '✓ additive shares reconstruct the product' : '✗ mismatch'}</p>`
      : '';
  return `
    <div class="mta-diagram" role="group" aria-label="MtA step-through diagram, step ${m.step} of 5">
      <p class="mono mta-caption" role="status">${mtaStepCaption(m.step)}</p>
      <div class="mta-cols">
        <div class="mta-col p1"><span class="mta-party">Party 1</span>${p1}</div>
        <div class="mta-col channel"><span class="mta-party">Paillier channel</span>${channel || '<span class="mta-empty">—</span>'}</div>
        <div class="mta-col p2"><span class="mta-party">Party 2</span>${p2}</div>
      </div>
      ${reveal}
    </div>`;
};

// ---------- Two-column party diagram for signing output ----------
// Places every SignResult value in the column of the party that holds it, with
// a central broadcast lane for values that are actually sent. The 🔒 markers for
// σ₁/σ₂ are preserved in-place: they sit in each party's column and never cross
// the channel, making "no party holds the full key" spatially obvious.
const renderPartyDiagram = (res: SignResult | undefined): string => {
  const output = (value: string | bigint | undefined, chars: number): string =>
    res?.abortReason ? 'Withheld' : truncate(value, chars);
  const cell = (label: string, value: string, cls = ''): string =>
    `<div class="pd-cell ${cls}"><span class="pd-label">${label}</span><span class="pd-val mono">${value}</span></div>`;
  const p = (v: string | bigint | undefined, chars = 26): string => (res ? truncate(v, chars) : '—');
  return `
    <div class="party-diagram" role="group" aria-label="GG20 signing party diagram: values held by Party 1, the broadcast channel, and Party 2">
      <div class="pd-head pd-p1">Party 1 <span class="pd-sub">holds x₁, k₁, σ₁</span></div>
      <div class="pd-head pd-mid">Public / broadcast</div>
      <div class="pd-head pd-p2">Party 2 <span class="pd-sub">holds x₂, k₂, σ₂</span></div>

      <div class="pd-round" aria-hidden="true">Round 1 — commit nonces</div>
      ${cell('Γ₁ = γ₁·G', p(res?.Gamma1), 'pd-p1')}
      ${cell('broadcast Γ₁, Γ₂', res ? 'revealed →← so both can form Γ = Γ₁+Γ₂' : '—', 'pd-mid')}
      ${cell('Γ₂ = γ₂·G', p(res?.Gamma2), 'pd-p2')}

      <div class="pd-round" aria-hidden="true">Round 2 — MtA shares of δ=k·γ and σ=k·x</div>
      ${cell('δ₁ (share of k·γ)', p(res?.delta1, 22), 'pd-p1')}
      ${cell('δ = δ₁+δ₂ = k·γ', res ? `revealed: ${truncate(res.delta, 22)}` : '—', 'pd-mid')}
      ${cell('δ₂ (share of k·γ)', p(res?.delta2, 22), 'pd-p2')}
      ${cell('🔒 σ₁ (share of k·x)', res ? 'held by P1 — never sent' : '—', 'pd-p1 pd-locked')}
      ${cell('— never broadcast —', res ? 'σ is the secret; only its shares exist' : '—', 'pd-mid pd-dim')}
      ${cell('🔒 σ₂ (share of k·x)', res ? 'held by P2 — never sent' : '—', 'pd-p2 pd-locked')}

      <div class="pd-round" aria-hidden="true">Round 3 — local sᵢ, then s = s₁+s₂</div>
      ${cell('R = δ⁻¹·Γ = k⁻¹·G', res ? truncate(res.R, 22) : '—', 'pd-mid')}
      ${cell('s₁ = e·k₁ + r·σ₁', output(res?.s1, 22), 'pd-p1')}
      ${cell('s = s₁ + s₂', output(res?.s, 22), 'pd-mid')}
      ${cell('s₂ = e·k₂ + r·σ₂', output(res?.s2, 22), 'pd-p2')}

      <div class="pd-round" aria-hidden="true">Output</div>
      ${cell('r = R_x mod q', res ? truncate(res.r, 22) : '—', 'pd-mid')}
      ${cell('signature r‖s', output(res?.signatureHex, 40), 'pd-mid pd-out')}
    </div>`;
};

// ---------- Phase-5 consistency checks ----------
// GG20 does not wait for the final signature to fail. Before any party releases
// sᵢ, two point identities are checked against the values the protocol just
// produced. Both are computed in gg20.ts on every run; this only displays them.
const renderPhase5 = (res: SignResult | undefined): string => {
  const row = (label: string, expect: string, got: string | undefined, ok: boolean | undefined): string =>
    `<div class="p5-row ${res === undefined ? '' : ok ? 'ok' : 'danger'}">
       <span class="p5-label mono">${label}</span>
       <span class="p5-expect mono">expected ${expect}</span>
       <span class="p5-got mono">${res === undefined ? '—' : esc(truncate(got, 26))}</span>
       <span class="p5-mark">${res === undefined ? '' : ok ? '✓ holds' : '✗ FAILS'}</span>
     </div>`;
  return `
    <div class="phase5" role="group" aria-label="GG20 Phase-5 consistency checks">
      <h3 class="p5-head">Phase 5 — the protocol's own consistency checks</h3>
      <p class="plain-lead">Each party multiplies <em>its own</em> share into R and broadcasts only the resulting curve point — recovering the share from it would be a discrete log, so nothing secret leaves anyone. An honest run satisfies both identities. A party that used another γᵢ in the MtA breaks them, <strong>if it reports its own points truthfully</strong>. GG20 asks for a zero-knowledge proof with each point to make sure of that; this demo does not, so a party can fake its points (second box above).</p>
      ${row('Σ kᵢ·R', 'G (the generator)', res?.checks.kR, res?.checks.kROk)}
      ${row('Σ σᵢ·R', 'X (the wallet public key)', res?.checks.sigmaR, res?.checks.sigmaROk)}
      <p class="mono p5-verdict ${res === undefined ? '' : res.checks.ok && res.verified ? 'ok' : 'danger'}" role="status">${
        res === undefined
          ? 'Pending — run signing above'
          : res.checks.ok
            ? res.fakePoints && res.cheat
              ? '✓ both identities hold, but Party 2 faked its points: it sent G − k₁·R and X − σ₁·R. Party 1 releases s₁, and the signature fails.'
              : '✓ both identities hold — the protocol proceeds to release s₁ and s₂'
            : '✗ abort: the deviation is caught here, before any sᵢ is released'
      }</p>
    </div>`;
};

// ---------- Render ----------

const rerender = (): void => {
  const p = state.paillierDemo;
  const d = state.dkg;
  const s = state.sign;
  const mta = state.mta;
  const z = state.zk;
  const res = s.result;
  const ready = Boolean(d.p1 && d.p2 && d.jointPub);
  const zkReady = Boolean(z.pk && z.aux);

  const zkRunRows = (run: ZkRun | undefined): string =>
    run
      ? `
        <p class="mono">m (secret plaintext, hidden in proof): ${run.m >= ORDER ? `${truncate(run.m, 20)} — ${run.m.toString(2).length} bits` : 'a valid share < q (at most 256 bits)'}</p>
        <p class="mono">s₁ = e·m + α: ${run.proof.s1.toString(2).length} bits   (range bound q³ = ${RANGE_BOUND.toString(2).length} bits)</p>
        <p class="mono ${run.verdict.rangeOk ? 'ok' : 'danger'}">① range bound (0 ≤ s₁ ≤ q³): ${run.verdict.rangeOk ? '✓ pass' : '✗ FAIL'}</p>
        <p class="mono ${run.verdict.challengeOk ? 'ok' : 'danger'}">② Fiat–Shamir challenge: ${run.verdict.challengeOk ? '✓ pass' : '✗ FAIL'}</p>
        <p class="mono ${run.verdict.paillierOk ? 'ok' : 'danger'}">③ Paillier relation (1+N)^s₁·s^N ≡ u·c^e: ${run.verdict.paillierOk ? '✓ pass' : '✗ FAIL'}</p>
        <p class="mono ${run.verdict.commitmentOk ? 'ok' : 'danger'}">④ commitment relation h₁^s₁·h₂^s₂ ≡ w·z^e: ${run.verdict.commitmentOk ? '✓ pass' : '✗ FAIL'}</p>
        <p class="mono ${run.verdict.ok ? 'ok' : 'danger'}">verdict: ${run.verdict.ok ? '✓ accepted' : '✗ rejected'} — ${esc(run.verdict.reason)}</p>`
      : '';

  app.innerHTML = `
    <div class="cl-hero">
      <div class="cl-hero-main">
        <h1 class="cl-hero-title">GG20 Wallet</h1>
        <p class="cl-hero-sub">Threshold ECDSA · 2-of-2 MPC · secp256k1</p>
        <p class="cl-hero-desc">
          Run a faithful 2-of-2 GG20 signer that produces one standard secp256k1 signature via real Paillier encryption and MtA share conversion — the full private key is never reconstructed.
        </p>
        <p class="banner">
          🔬 Educational sizes: Paillier uses 1024-bit n (production: ≥2048-bit). The cryptographic
          <em>logic</em> of key generation, MtA and signing is GG20's; the key sizes are smaller, and most of its commitments and ZK proofs are left out.
        </p>
      </div>
      <aside class="cl-hero-why" aria-label="Why it matters">
        <span class="cl-hero-why-label">WHY IT MATTERS</span>
        <p class="cl-hero-why-text">
          Most major assets still ride on secp256k1/ECDSA, so institutional custody depends on threshold ECDSA that never assembles the key. Production MtA requires the full proof and parameter-validation stack.
        </p>
      </aside>
    </div>
    <nav class="exhibit-strip" aria-label="Exhibits">
      <ol role="list">
        <li><a class="exhibit-strip-item" href="#exhibit-1"><span class="exhibit-strip-num" aria-hidden="true">01</span> Why ECDSA Threshold Is Hard</a></li>
        <li><a class="exhibit-strip-item" href="#exhibit-2"><span class="exhibit-strip-num" aria-hidden="true">02</span> Paillier Encryption: The MPC Primitive</a></li>
        <li><a class="exhibit-strip-item" href="#exhibit-3"><span class="exhibit-strip-num" aria-hidden="true">03</span> GG20 Distributed Key Generation</a></li>
        <li><a class="exhibit-strip-item" href="#exhibit-4"><span class="exhibit-strip-num" aria-hidden="true">04</span> GG20 Threshold Signing</a></li>
        <li><a class="exhibit-strip-item" href="#exhibit-5"><span class="exhibit-strip-num" aria-hidden="true">05</span> Security: What GG20 Protects Against</a></li>
        <li><a class="exhibit-strip-item" href="#exhibit-6"><span class="exhibit-strip-num" aria-hidden="true">06</span> Zero-Knowledge Range Proof</a></li>
        <li><a class="exhibit-strip-item" href="#exhibit-7"><span class="exhibit-strip-num" aria-hidden="true">07</span> The Full Identifiable-Abort Stack</a></li>
        <li><a class="exhibit-strip-item" href="#exhibit-8"><span class="exhibit-strip-num" aria-hidden="true">08</span> Threshold ECDSA in Production</a></li>
      </ol>
    </nav>

    <main id="main-content" role="main">
      <section class="exhibit start-here" id="start-here" aria-labelledby="start-heading">
        <h2 id="start-heading">Start here — the 30-second path</h2>
        <p>New to threshold signing? The exhibits build on each other. Follow this order and you will watch two parties sign a Bitcoin transaction without either one ever holding the key:</p>
        <ol class="start-steps">
          <li><strong>Generate both parties</strong> (Exhibit 3) → then <em>Open commitments</em> to form the shared wallet key.</li>
          <li><strong>See MtA happen</strong> (Exhibit 4): step through how a secret product becomes two harmless shares — this is the idea the whole protocol rests on.</li>
          <li><strong>Sign</strong> (Exhibit 4): run all rounds and watch the two-party diagram; then <em>Verify</em> the result is an ordinary secp256k1 signature.</li>
          <li><strong>Toggle "malicious Party 2"</strong> and re-sign to see cheating detected.</li>
          <li><strong>Run the range proof</strong> (Exhibit 6): see the one inequality that blocks the wraparound attack.</li>
        </ol>
        <p class="start-tip">Unfamiliar with a symbol like ${sym('γ')}, ${sym('δ')} or ${sym('σ')}? Every one is glossed inline (hover or focus it) and collected here:</p>
        ${glossaryKey()}
      </section>

      <section class="exhibit" id="exhibit-1" aria-labelledby="ex1-heading">
        <h2 id="ex1-heading">Exhibit 1 — Why ECDSA Threshold Is Hard</h2>
        <h3>Standard ECDSA recap</h3>
        <p class="plain-lead">In plain terms: a signature is a number ${sym('s')} computed from a fresh random ${sym('k', 'nonce k')}, the message hash, and the secret key ${sym('x')} — thresholding must produce this same number without either secret ever existing in one place.</p>
        <div class="math" tabindex="0" role="group" aria-label="Standard ECDSA equations">x ∈ Z_n, X = x·G, R = k·G, r = R_x mod n, s = k⁻¹(H(m) + r·x) mod n</div>
        <h3>The threshold problem</h3>
        <p>In threshold mode, no one holds full x or full k, but ECDSA still needs <span class="mono">k⁻¹(H + r·x)</span>. Inverting and multiplying <em>shared secrets</em> is nonlinear and requires interactive MPC.</p>
        <h3>Why FROST (Schnorr) is easier</h3>
        <div class="math" tabindex="0" role="group" aria-label="Schnorr signing equation">Schnorr: s = k + c·x (linear), so each signer computes s_i = k_i + c·x_i and shares simply add.</div>
        <h3>Why ECDSA is harder</h3>
        <div class="math" tabindex="0" role="group" aria-label="ECDSA signing equation">ECDSA: s = k⁻¹(H + r·x). The k⁻¹ and r·x terms force secure multiplication of secret shares.</div>
        <div class="table-wrap" tabindex="0" role="group" aria-labelledby="t-frost-gg20-caption">
          <table>
            <caption id="t-frost-gg20-caption">FROST vs GG20 comparison</caption>
            <thead>
              <tr><th scope="col">Property</th><th scope="col">FROST (Schnorr)</th><th scope="col">GG20 (ECDSA)</th></tr>
            </thead>
            <tbody>
              <tr><th scope="row">Signature equation</th><td>s = k + c·x</td><td>s = k⁻¹(H + r·x)</td></tr>
              <tr><th scope="row">Key relationship</th><td>Linear</td><td>Nonlinear (k⁻¹, r·x)</td></tr>
              <tr><th scope="row">Threshold technique</th><td>Simple share sum</td><td>Paillier MtA + MPC</td></tr>
              <tr><th scope="row">Setup complexity</th><td>Moderate (VSS)</td><td>High (DKG + Paillier)</td></tr>
              <tr><th scope="row">Signing rounds</th><td>2</td><td>3+</td></tr>
              <tr><th scope="row">Identifiable abort</th><td>✓ (RFC 9591)</td><td>✓ (GG20)</td></tr>
              <tr><th scope="row">Deployed in</th><td>Several Schnorr and EdDSA systems</td><td>Custody wallets, now often with successors (Exhibit 8)</td></tr>
            </tbody>
          </table>
        </div>
        <div class="callout"><strong>Why this matters:</strong> most major assets remain secp256k1/ECDSA, so institutional MPC custody depends on threshold ECDSA such as GG20 and its successors.</div>
        <p><a href="https://systemslibrarian.github.io/crypto-lab-frost-threshold/" target="_blank" rel="noreferrer">For threshold Schnorr (FROST), see the dedicated demo</a>.</p>
      </section>

      <section class="exhibit" id="exhibit-2" aria-labelledby="ex2-heading">
        <h2 id="ex2-heading">Exhibit 2 — Paillier Encryption: The MPC Primitive</h2>
        <p>Paillier is <em>additively homomorphic</em>: you can add encrypted values, and multiply an encrypted value by a public scalar, without decrypting. GG20 builds its secure multiplication (MtA) on exactly these two identities.</p>
        <p class="plain-lead">In plain terms: these two rules let one party do arithmetic <em>on someone else's locked box</em> — add a number into it, or scale it — without ever opening it. That is the whole trick MtA needs.</p>
        <div class="math" tabindex="0" role="group" aria-label="Paillier homomorphic identities">Enc(a) · Enc(b) = Enc(a + b) mod n²,    Enc(a)^k = Enc(a·k) mod n²</div>
        <div class="controls">
          <button id="paillier-keygen" type="button">Generate readable Paillier (small)</button>
          <button id="paillier-add" type="button" ${p.keypair ? '' : 'disabled'}>Enc(7) · Enc(3) → ?</button>
          <button id="paillier-scalar" type="button" ${p.keypair ? '' : 'disabled'}>Enc(5)⁴ → ?</button>
        </div>
        <div aria-live="polite" aria-atomic="true">
          <p class="mono">Public n: ${truncate(p.keypair?.n)}</p>
          <p class="mono">Additive homomorphism:    ${esc(p.addOutput ?? 'Pending')}</p>
          <p class="mono">Scalar multiplication:    ${esc(p.scalarOutput ?? 'Pending')}</p>
        </div>
        <div class="callout">In GG20 one party operates on another party's <em>encrypted</em> share — adding a blind and multiplying by a private scalar — without ever seeing the plaintext. That is the engine of Exhibit 4.</div>
        ${honesty(
          'The homomorphic identities and the keygen/encrypt/decrypt are the genuine Paillier scheme (DCR-based).',
          'Tiny primes are used here so the ciphertexts are short enough to read. Exhibits 3–4 use a 1024-bit modulus.'
        )}
      </section>

      <section class="exhibit" id="exhibit-3" aria-labelledby="ex3-heading">
        <h2 id="ex3-heading">Exhibit 3 — GG20 Distributed Key Generation (2-of-2)</h2>
        <p>Each party samples a secret share xᵢ, broadcasts a hash commitment H(Xᵢ) <em>before</em> revealing Xᵢ = xᵢ·G (so no one can adaptively choose their share), and publishes Encᵢ(xᵢ) under their own Paillier key for later use in signing. The wallet's public key is X = X₁ + X₂.</p>
        <div class="controls">
          <button id="dkg-p1" type="button" ${d.generating ? 'disabled' : ''}>${d.generating === 'p1' ? 'Generating 1024-bit key…' : 'Generate Party 1'}</button>
          <button id="dkg-p2" type="button" ${d.generating ? 'disabled' : ''}>${d.generating === 'p2' ? 'Generating 1024-bit key…' : 'Generate Party 2'}</button>
          <button id="dkg-joint" type="button" ${d.p1 && d.p2 ? '' : 'disabled'}>Open commitments → joint public key</button>
        </div>
        <div aria-live="polite" aria-atomic="true">
          <p class="mono">P1 commitment H(X₁): ${truncate(d.p1?.commitment)}</p>
          <p class="mono">P1 X₁ = x₁·G:        ${truncate(d.p1?.X)}</p>
          <p class="mono">P1 Enc(x₁):          ${truncate(d.p1?.cX)}</p>
          <p class="mono">P2 commitment H(X₂): ${truncate(d.p2?.commitment)}</p>
          <p class="mono">P2 X₂ = x₂·G:        ${truncate(d.p2?.X)}</p>
          <p class="mono">P2 Enc(x₂):          ${truncate(d.p2?.cX)}</p>
          <p class="mono accent">Joint public key X = X₁ + X₂: ${truncate(d.jointPub)}</p>
          ${d.selfCheck ? `<p class="mono ${d.jointPub ? 'ok' : 'danger'}">${esc(d.selfCheck)}</p>` : ''}
        </div>
        <div class="callout">x₁ and x₂ stay on their own party. The shares are never summed into a single secret — not here, and not during signing.</div>
        ${honesty(
          'Hash-commit-then-reveal ordering, real secp256k1 key shares, and real Paillier encryption of each share.',
          'A trusted "open commitments" step stands in for the full broadcast channel; n = 2 parties; no Feldman/VSS for t < n.'
        )}
      </section>

      <section class="exhibit" id="exhibit-4" aria-labelledby="ex4-heading">
        <h2 id="ex4-heading">Exhibit 4 — GG20 Threshold Signing (faithful, no key reconstruction)</h2>
        ${ready ? '' : '<p class="warn" role="status">Complete Exhibit 3 (both parties + joint key) to enable signing.</p>'}
        <ol class="flow">
          <li><strong>Round 1:</strong> P1 picks (${sym('k', 'k₁')}, ${sym('γ', 'γ₁')}), P2 picks (${sym('k', 'k₂')}, ${sym('γ', 'γ₂')}); each publishes ${sym('Γ', 'Γᵢ')} = γᵢ·G.</li>
          <li><strong>Round 2:</strong> MtA over Paillier converts the cross-products into additive shares of ${sym('δ', 'δ = k·γ')} and ${sym('σ', 'σ = k·x')} — <em>this is the step the diagram below unpacks.</em></li>
          <li><strong>Round 3:</strong> reveal ${sym('δ')}, set ${sym('R')} = δ⁻¹·Γ = k⁻¹·G, each party computes sᵢ = ${sym('e')}·kᵢ + ${sym('r')}·σᵢ; output ${sym('s')} = s₁ + s₂.</li>
        </ol>

        <section class="mta-explainer" aria-labelledby="mta-heading">
          <h3 id="mta-heading">The crux: how MtA turns a secret <em>product</em> into two harmless <em>sums</em></h3>
          <p class="plain-lead">GG20 needs P1's value <span class="mono-inline">a</span> times P2's value <span class="mono-inline">b</span>, but neither will reveal their number. MtA hands each party a <em>share</em> — ${sym('α', 'α')} to P1, ${sym('β', 'β')} to P2 — such that <strong>α + β = a·b</strong>, and neither share alone tells you anything. Step through a <em>real</em> run below (small readable numbers; the identical math runs at 1024-bit during signing):</p>
          <div class="controls">
            <button id="mta-run" type="button">${mta.trace ? 'New MtA example' : 'Load an MtA example (real numbers)'}</button>
            <button id="mta-next" type="button" ${mta.trace && mta.step < 5 ? '' : 'disabled'}>Next step →</button>
            <button id="mta-reset" type="button" ${mta.trace ? '' : 'disabled'}>Reset</button>
          </div>
          ${renderMtaDiagram(mta)}
          ${honesty(
            'Every value shown is a genuine MtA computation (mtaTrace in the crypto core, unit-tested): encA is a real Paillier ciphertext of a, cReply = encA^b·Enc(β′) is real homomorphic evaluation, and α+β=a·b is recomputed and checked, not asserted.',
            'Small primes keep the ciphertexts short enough to read; signing (below) runs the same steps at 1024-bit. The ZK range proof each MtA message also carries is shown separately in Exhibit 6.'
          )}
        </section>
        <label for="message">Message to sign</label>
        <input id="message" type="text" value="${esc(s.message)}" ${ready ? '' : 'disabled'} />
        <label class="check">
          <input id="cheat" type="checkbox" ${s.cheat ? 'checked' : ''} ${ready ? '' : 'disabled'} />
          Simulate a malicious Party 2 (commit Γ₂ inconsistent with the γ₂ used in MtA)
        </label>
        <label class="check">
          <input id="fake-points" type="checkbox" ${s.fakePoints ? 'checked' : ''} ${ready ? '' : 'disabled'} />
          Party 2 also fakes its Phase-5 points (it waits for Party 1's points and sends G − k₁·R and X − σ₁·R)
        </label>
        <div class="controls">
          <button id="sign-run" type="button" ${ready ? '' : 'disabled'}>Run GG20 signing (all rounds)</button>
          <button id="sign-verify" type="button" ${res?.signatureHex ? '' : 'disabled'}>Verify with @noble/curves</button>
          <button id="self-test" type="button" ${ready && !s.selfTest?.running ? '' : 'disabled'}>${s.selfTest?.running ? 'Running…' : 'Self-test: 25 random signings'}</button>
        </div>
        <p class="plain-lead">The result below is laid out as a <strong>party diagram</strong>: each value sits in the column of the party that physically holds it. The centre lane is the public/broadcast channel — only values there ever leave a party. Notice ${sym('σ', 'σ₁')} and ${sym('σ', 'σ₂')} never do.</p>
        <div aria-live="polite" aria-atomic="true">
          ${res ? `<p>Last signing run for <code>${esc(JSON.stringify(s.resultMessage))}</code>. ${res.cheat ? 'Inconsistent commitment selected.' : 'Honest commitments selected.'}${res.fakePoints ? ' Faked Phase-5 points selected.' : ''}</p>` : ''}
          ${renderPartyDiagram(res)}
          ${renderPhase5(res)}
          <p class="mono verify-line" role="status">Verification: ${
            res === undefined ? 'Pending — run signing above' : res.abortReason ? 'No signature to verify — signing aborted' : res.verified ? '✓ valid standard ECDSA signature' : '✗ invalid'
          }</p>
          ${s.verifyEcho ? `<p id="message-verdict" class="mono ${s.verifyEchoOk ? 'ok' : 'danger'}">${esc(s.verifyEcho)}</p>` : ''}
          ${res?.abortReason ? `<p class="danger" role="alert">⚠ Signing aborted: ${esc(res.abortReason)}</p>` : ''}
          ${
            s.selfTest && !s.selfTest.running
              ? `<p class="mono ${s.selfTest.pass === s.selfTest.total ? 'ok' : 'danger'}">Self-test: ${s.selfTest.pass}/${s.selfTest.total} random signatures verified — and the secret was never reconstructed in any run.</p>`
              : ''
          }
        </div>
        <div class="callout"><strong>🔒 The key claim, made testable:</strong> nowhere in the code is x₁+x₂ or k₁+k₂ ever computed during signing. P1 holds σ₁, P2 holds σ₂, and s = s₁ + s₂ where each sᵢ is computed locally. The self-test proves 25 such signatures verify against the public key.</div>
        ${honesty(
          'Real MtA over 1024-bit Paillier, the genuine δ = k·γ nonce-inversion (R = δ⁻¹·Γ = k⁻¹·G), the two GG18/GG20 Phase-5 identities evaluated on every run, and an output that verifies as an ordinary secp256k1 signature. The abort verdict is derived from those identities, not from knowing which toggle you set.',
          'The ZK proofs that accompany each Phase-5 broadcast are omitted. A deviation is therefore detected only when the deviating party reports its points truthfully (the second box shows the gap), and it is not attributed to a party. The hash commitments that GG20 makes to each Γᵢ and opens only after δ is known, and its commitments to σᵢ, are left out too. δ is revealed in the clear as in the protocol.'
        )}
      </section>

      <section class="exhibit" id="exhibit-5" aria-labelledby="ex5-heading">
        <h2 id="ex5-heading">Exhibit 5 — Security: What GG20 Protects Against</h2>
        <p>GG20 targets malicious adversaries with identifiable abort (Gennaro–Goldfeder, ePrint 2020/540), extending GG18's practical threshold ECDSA design.</p>
        <ul>
          <li>Γᵢ = γᵢ·G hides γᵢ under discrete-log hardness.</li>
          <li>Enc(xᵢ) hides xᵢ under Paillier semantic security (DCR assumption).</li>
          <li>MtA range proofs stop a malicious signer injecting out-of-range shares that would wrap modulo n — <strong>run this proof yourself in Exhibit 6</strong>.</li>
          <li>Joint nonce generation removes any single party's ability to reuse or bias k.</li>
        </ul>
        <div class="math" tabindex="0" role="group" aria-label="Nonce-reuse key-recovery equations">If ECDSA reuses nonce k with same r: x = (s·k − H(m))·r⁻¹, and k = (H(m₁)−H(m₂))·(s₁−s₂)⁻¹ — the key leaks.</div>
        <div class="table-wrap" tabindex="0" role="group" aria-labelledby="t-gg20-frost-security-caption">
          <table>
            <caption id="t-gg20-frost-security-caption">GG20 vs FROST security comparison</caption>
            <thead>
              <tr><th scope="col">Property</th><th scope="col">GG20 (ECDSA)</th><th scope="col">FROST (Schnorr)</th></tr>
            </thead>
            <tbody>
              <tr><th scope="row">Adversary model</th><td>Malicious with abort</td><td>Malicious with abort</td></tr>
              <tr><th scope="row">Nonce safety</th><td>Joint generation + Paillier MtA</td><td>Nonce commitments</td></tr>
              <tr><th scope="row">Key extraction risk</th><td>Paillier + range proofs</td><td>VSS-protected</td></tr>
              <tr><th scope="row">Complexity</th><td>High</td><td>Moderate</td></tr>
              <tr><th scope="row">Formal proof line</th><td>CCS / ePrint lineage</td><td>RFC 9591</td></tr>
            </tbody>
          </table>
        </div>
        <div class="callout">Why this matters: with all its proofs in place, the protocol can detect and attribute a deviation before key material is exposed. Try the two Party 2 boxes in Exhibit 4 to see a detection, and to see one that the missing proofs let through.</div>
      </section>

      <section class="exhibit" id="exhibit-6" aria-labelledby="ex6-heading">
        <h2 id="ex6-heading">Exhibit 6 — Zero-Knowledge Range Proof (runnable)</h2>
        <!-- runnable ZK range proof -->
        <p>This standalone GG18/Lindell-style proof demonstrates a response bound and two algebraic relations. Honest inputs use m ∈ [0, q); the verifier checks 0 ≤ s₁ ≤ q³, challenge consistency, and the equations below. These are different claims: <strong>acceptance does not prove the exact plaintext interval [0, q)</strong>. A constructed transcript for m = q passes all four checks.</p>
        <p>A wider extraction bound needs the published proof’s setup and soundness assumptions; it cannot be inferred from the response bound alone. This lab uses scaled-down parameters and does not wire this proof into its signing path. See the <a href="https://eprint.iacr.org/2019/114">GG18 revision of December 17, 2021</a> and <a href="https://eprint.iacr.org/2021/1621">Alpha-Rays, December 14, 2021</a> for why full MtA proof and parameter checks matter.</p>
        <p class="plain-lead">The near-N example below illustrates rejection by the response bound while the equations still hold. It is a particular negative control, not a proof that every out-of-interval plaintext is rejected.</p>
        <div class="math" tabindex="0" role="group" aria-label="Verifier predicates">Honest input: m ∈ [0, q). Verifier: 0 ≤ s₁ ≤ q³; e = H(N,c,z,u,w) mod q; (1+N)^s₁·s^N ≡ u·c^e; h₁^s₁·h₂^s₂ ≡ w·z^e.</div>
        <div class="controls">
          <button id="zk-setup" type="button" ${z.generating ? 'disabled' : ''}>${z.generating ? 'Generating…' : 'Trusted setup: Paillier key + aux (Ñ, h₁, h₂)'}</button>
          <button id="zk-honest" type="button" ${zkReady ? '' : 'disabled'}>Honest prover: m &lt; q</button>
          <button id="zk-malicious" type="button" ${zkReady ? '' : 'disabled'}>Malicious prover: m ≈ N (wraparound)</button>
        </div>
        <div aria-live="polite" aria-atomic="true">
          <p class="mono">Paillier n: ${truncate(z.pk?.n)}</p>
          <p class="mono">Aux Ñ: ${truncate(z.aux?.nTilde)}</p>
          <h3>Honest prover</h3>
          ${z.honest ? zkRunRows(z.honest) : '<p class="mono">— run the honest prover —</p>'}
          <h3>Malicious prover (out-of-range value)</h3>
          ${z.malicious ? zkRunRows(z.malicious) : '<p class="mono">— run the malicious prover —</p>'}
        </div>
        <div class="callout"><strong>Why this matters:</strong> the algebraic relations hold for the cheater too — only the <em>range bound</em> s₁ ≤ q³ catches them. This rejects the displayed near-N transcript; acceptance alone is not an exact-range or full-protocol security guarantee.</div>
        ${honesty(
          'A genuine, verifying Fiat–Shamir range proof: real Pedersen commitments mod Ñ, real Paillier relation mod N², actual challenge/equation checks and a response bound; tampering and the selected near-N example are rejected.',
          'The aux modulus uses a single trusted setup in-page (production: the verifier supplies Ñ so the prover cannot know log_{h₁} h₂); 512-bit primes; q³ slack rather than a tightened bound.'
        )}
      </section>

      <section class="exhibit" id="exhibit-7" aria-labelledby="ex7-heading">
        <h2 id="ex7-heading">Exhibit 7 — The Full Identifiable-Abort Stack</h2>
        <p>Exhibit 6 implements the MtA range proof. A production GG20 stack layers several more proofs on top to reach <em>identifiable</em> abort — every party can not only detect that the protocol failed, but cryptographically prove <em>which</em> party deviated. Here is the rest of the machinery, and exactly where this demo stops.</p>
        <h3>1. Paillier–Blum modulus proof (Πᵐᵒᵈ)</h3>
        <p>At key generation each party proves, in zero knowledge, that its Paillier modulus N is the product of two primes ≡ 3 (mod 4) and is square-free. This stops a malicious N for which decryption is ambiguous or the range proof is unsound. <em>Status here: assumed honest (we generate well-formed N).</em></p>
        <h3>2. MtA-with-check (range + discrete-log binding)</h3>
        <p>In the σ = k·x phase, the value being multiplied is a <em>committed key share</em> xᵢ with public point Xᵢ = xᵢ·G. MtA-with-check augments the range proof of Exhibit 6 with one extra equation proving the <em>same</em> m satisfies Xᵢ = m·G — so a party cannot use one value in the EC commitment and a different one inside Paillier. <em>Status here: range proof implemented (Exhibit 6); the DL-binding equation is described but not wired into the signing path.</em></p>
        <div class="math" tabindex="0" role="group" aria-label="MtA discrete-log binding check">Extra commitment: û = m·G (curve point);  extra check: s₁·G ≟ û + e·Xᵢ</div>
        <h3>3. Phase-5 consistency checks on R</h3>
        <p>Once R = δ⁻¹·Γ is formed, and <em>before</em> any party releases its sᵢ, each party broadcasts kᵢ·R and σᵢ·R — curve points, not scalars, so no share is revealed. The others then check two identities. A party that used a γᵢ other than the one behind its Γᵢ breaks them. A mismatch (exactly what the "malicious Party 2" toggle in Exhibit 4 induces) aborts the round. GG20 sends a zero-knowledge proof with each point, so that a party cannot send a point made to fit the sum. <em>Status here: the two identities are evaluated on every signing run (the Phase-5 panel in Exhibit 4); the proofs are not implemented, and the second box in Exhibit 4 shows what that permits.</em></p>
        <div class="math" tabindex="0" role="group" aria-label="Phase-5 consistency checks">Σ kᵢ·R ≟ G   (since Σkᵢ = k and R = k⁻¹·G)      Σ σᵢ·R ≟ X   (since Σσᵢ = k·x)</div>
        <h3>4. Type-5 and Type-7 aborts (attribution)</h3>
        <p>If the final signature fails, GG20 runs a blame phase: parties reveal additional commitments and ZK proofs so honest parties agree on the single cheating identity. The "type-5"/"type-7" labels refer to the protocol phase whose proof failed. This is the step that turns <em>detection</em> into <em>identification</em>. <em>Status here: described, not implemented — faithful attribution needs every preceding proof in place.</em></p>
        <div class="callout">The honest takeaway: telling that a run failed (does the protocol output a valid signature?) is cheap and real in this demo. Stopping before a share is released needs truthful Phase-5 points, and GG20 proves those. Attribution (who cheated?) requires the full proof stack above; we implement its keystone — the range proof — and document the rest rather than fake it.</div>
        <div class="table-wrap" tabindex="0" role="group" aria-labelledby="t-proof-obligations-caption">
          <table>
            <caption id="t-proof-obligations-caption">Proof obligations in production GG20 vs. this demo</caption>
            <thead><tr><th scope="col">Component</th><th scope="col">Purpose</th><th scope="col">This demo</th></tr></thead>
            <tbody>
              <tr><th scope="row">secp256k1 + Paillier + MtA</th><td>Joint signing without key reconstruction</td><td>✓ implemented</td></tr>
              <tr><th scope="row">MtA range proof</th><td>Prevent out-of-range / wraparound</td><td>✓ implemented (Exhibit 6)</td></tr>
              <tr><th scope="row">Phase-5 checks (Σkᵢ·R, Σσᵢ·R)</th><td>Detect a deviating party before sᵢ is released</td><td>✓ implemented (Exhibit 4)</td></tr>
              <tr><th scope="row">Proofs with the Phase-5 points</th><td>Stop a party from sending points made to fit the sums</td><td>○ described</td></tr>
              <tr><th scope="row">Paillier–Blum proof</th><td>Well-formed modulus</td><td>○ assumed honest</td></tr>
              <tr><th scope="row">MtA DL-binding</th><td>Tie Paillier value to Xᵢ</td><td>○ described</td></tr>
              <tr><th scope="row">Type-5/7 blame phase</th><td>Attribute the cheater</td><td>○ described</td></tr>
            </tbody>
          </table>
        </div>
      </section>

      <section class="exhibit" id="exhibit-8" aria-labelledby="ex8-heading" role="region">
        <h2 id="ex8-heading">Exhibit 8 — Threshold ECDSA in Production</h2>
        <h3>Deployment snapshots</h3>
        <p>These products use threshold ECDSA. They do not all use GG20.</p>
        <ul>
          <li><strong>Fireblocks:</strong> institutional MPC custody. Its own protocol is <a href="https://www.fireblocks.com/bitforge" target="_blank" rel="noreferrer">MPC-CMP</a>, a successor in the CGGMP line, not GG20.</li>
          <li><strong>Coinbase and ZenGo:</strong> two-party wallets (device + service share). The same page lists both with the Lindell 2017 two-party protocol, not GG20, at the time of the 2023 BitForge disclosure.</li>
          <li><strong>Curv / PayPal:</strong> enterprise MPC custody architecture adopted in PayPal's stack.</li>
        </ul>
        <h3>Why MPC over multisig</h3>
        <p>On-chain multisig reveals policy and adds script overhead. Threshold ECDSA emits one standard secp256k1 signature, indistinguishable from a single-signer flow — exactly the signature Exhibit 4 produces.</p>
        <h3>Protocol family</h3>
        <ul>
          <li>GG18 (2018): practical threshold ECDSA baseline.</li>
          <li>GG20 (2020) adds identifiable abort. This demo runs the consistency checks. Attribution requires the additional proofs described in Exhibit 7.</li>
          <li>DKLS18 / DKLS23: OT-based 2-party ECDSA family (no Paillier).</li>
          <li>CGGMP21: newer efficiency-focused MPC-ECDSA line.</li>
        </ul>
      </section>
    </main>
    ${glossDescriptions()}
  `;

  bindEvents();
  markExhibitStrip();
};

/**
 * The exhibit strip is a jump menu: each link scrolls to its exhibit, whose
 * scroll-margin-top clears the sticky top bar. While the page scrolls, the
 * link of the exhibit being read carries aria-current="true", which the strip
 * underlines in the accent. The page re-renders on every state change, so the
 * links are looked up afresh each time.
 */
function markExhibitStrip(): void {
  const links = Array.from(document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item'));
  let current = 0;
  links.forEach((link, i) => {
    const target = document.getElementById((link.getAttribute('href') ?? '').slice(1));
    if (target && target.getBoundingClientRect().top <= 120) current = i;
  });
  links.forEach((link, i) => {
    if (i === current) link.setAttribute('aria-current', 'true');
    else link.removeAttribute('aria-current');
  });
}

window.addEventListener('scroll', markExhibitStrip, { passive: true });
window.addEventListener('resize', markExhibitStrip);

// ---------- Events ----------

const resetDownstream = (): void => {
  state.sign.result = undefined;
  state.sign.resultMessage = undefined;
  state.sign.verifyEcho = undefined;
  state.sign.verifyEchoOk = undefined;
  state.sign.selfTest = undefined;
};

const bindEvents = (): void => {
  // Exhibit 2 — Paillier playground (small, readable key)
  document.querySelector<HTMLButtonElement>('#paillier-keygen')?.addEventListener('click', () => {
    state.paillierDemo.keypair = paillierKeygen(16);
    state.paillierDemo.addOutput = undefined;
    state.paillierDemo.scalarOutput = undefined;
    rerender();
  });

  document.querySelector<HTMLButtonElement>('#paillier-add')?.addEventListener('click', () => {
    const key = state.paillierDemo.keypair;
    if (!key) return;
    const c1 = paillierEncrypt(7n, key);
    const c2 = paillierEncrypt(3n, key);
    const m = paillierDecrypt(mod(c1 * c2, key.nsq), key);
    state.paillierDemo.addOutput = `Dec(Enc(7)·Enc(3)) = ${m} ${m === 10n ? '= 7+3 ✓' : '≠ 7+3 ✗'}`;
    rerender();
  });

  document.querySelector<HTMLButtonElement>('#paillier-scalar')?.addEventListener('click', () => {
    const key = state.paillierDemo.keypair;
    if (!key) return;
    const m = paillierDecrypt(modPow(paillierEncrypt(5n, key), 4n, key.nsq), key);
    state.paillierDemo.scalarOutput = `Dec(Enc(5)⁴) = ${m} ${m === 20n ? '= 5·4 ✓' : '≠ 5·4 ✗'}`;
    rerender();
  });

  // Exhibit 3 — DKG
  const generateParty = async (which: 'p1' | 'p2'): Promise<void> => {
    state.dkg.generating = which;
    rerender();
    await tick(); // let the "Generating…" state paint before the CPU-bound keygen
    state.dkg[which] = await makeParty();
    state.dkg.jointPub = undefined;
    state.dkg.selfCheck = undefined;
    state.dkg.generating = undefined;
    resetDownstream();
    rerender();
  };

  document.querySelector<HTMLButtonElement>('#dkg-p1')?.addEventListener('click', () => void generateParty('p1'));
  document.querySelector<HTMLButtonElement>('#dkg-p2')?.addEventListener('click', () => void generateParty('p2'));

  document.querySelector<HTMLButtonElement>('#dkg-joint')?.addEventListener('click', async () => {
    const { p1, p2 } = state.dkg;
    if (!p1 || !p2) return;
    // Open commitments: verify each revealed Xᵢ matches its earlier hash commitment.
    const ok1 = (await sha256Hex(p1.X)) === p1.commitment;
    const ok2 = (await sha256Hex(p2.X)) === p2.commitment;
    if (p1 !== state.dkg.p1 || p2 !== state.dkg.p2) return;
    if (!ok1 || !ok2) {
      state.dkg.selfCheck = '✗ Commitment mismatch — aborting DKG.';
      state.dkg.jointPub = undefined;
      rerender();
      return;
    }
    // Each party checks its own public share. Only public points are added.
    const sharesMatch = scalarToPointHex(p1.x) === p1.X && scalarToPointHex(p2.x) === p2.X;
    state.dkg.jointPub = sharesMatch ? pointAddHex(p1.X, p2.X) : undefined;
    state.dkg.selfCheck = sharesMatch
      ? '✓ Consistency check passed: each public share matches its local secret share. The joint public key is X₁ + X₂.'
      : '✗ Public share mismatch. Signing is unavailable.';
    resetDownstream();
    rerender();
  });

  // Exhibit 4 — MtA step-through (real numbers, kept small for readability)
  const loadMtaExample = (): void => {
    const key = paillierKeygen(16); // readable Paillier modulus
    // small secrets a, b and a small blind so α = a·b + β′ stays legible; the
    // identical computation runs at 1024-bit inside signing below.
    const a = 3n + (randomScalar() % 40n);
    const b = 3n + (randomScalar() % 40n);
    state.mta.key = key;
    state.mta.trace = mtaTrace(a, b, key, 12);
    state.mta.step = 1;
    rerender();
  };
  document.querySelector<HTMLButtonElement>('#mta-run')?.addEventListener('click', loadMtaExample);
  document.querySelector<HTMLButtonElement>('#mta-next')?.addEventListener('click', () => {
    if (state.mta.trace && state.mta.step < 5) {
      state.mta.step += 1;
      rerender();
    }
  });
  document.querySelector<HTMLButtonElement>('#mta-reset')?.addEventListener('click', () => {
    state.mta = { step: 0 };
    rerender();
  });

  // Exhibit 4 — signing
  document.querySelector<HTMLInputElement>('#message')?.addEventListener('input', (e) => {
    state.sign.message = (e.currentTarget as HTMLInputElement).value;
    state.sign.verifyEcho = undefined;
    state.sign.verifyEchoOk = undefined;
    document.getElementById('message-verdict')?.remove();
  });

  document.querySelector<HTMLInputElement>('#cheat')?.addEventListener('change', (e) => {
    state.sign.cheat = (e.currentTarget as HTMLInputElement).checked;
  });

  document.querySelector<HTMLInputElement>('#fake-points')?.addEventListener('change', (e) => {
    state.sign.fakePoints = (e.currentTarget as HTMLInputElement).checked;
  });

  document.querySelector<HTMLButtonElement>('#sign-run')?.addEventListener('click', async () => {
    const { p1, p2, jointPub } = state.dkg;
    if (!p1 || !p2 || !jointPub) return;
    state.sign.verifyEcho = undefined;
    state.sign.verifyEchoOk = undefined;
    const { message, cheat, fakePoints } = state.sign;
    try {
      const digest = await sha256Bytes(message);
      if (p1 !== state.dkg.p1 || p2 !== state.dkg.p2 || jointPub !== state.dkg.jointPub) return;
      state.sign.result = gg20Sign({ p1, p2, jointPub }, digest, cheat, fakePoints);
      state.sign.resultMessage = message;
    } catch (err) {
      state.sign.result = undefined;
      state.sign.verifyEcho = err instanceof Error ? `Aborted: ${err.message}` : String(err);
      state.sign.verifyEchoOk = false;
    }
    rerender();
  });

  document.querySelector<HTMLButtonElement>('#sign-verify')?.addEventListener('click', async () => {
    const { jointPub } = state.dkg;
    const res = state.sign.result;
    if (!jointPub || !res?.signatureHex) return;
    const message = state.sign.message;
    const digest = await sha256Bytes(message);
    if (res !== state.sign.result || message !== state.sign.message || jointPub !== state.dkg.jointPub) return;
    const ok = verifySignature(res.signatureHex, digest, jointPub);
    state.sign.verifyEchoOk = ok;
    state.sign.verifyEcho = `secp256k1.verify(sig, SHA-256("${truncate(message, 28)}"), X) → ${ok ? 'true ✓' : 'false ✗'}`;
    rerender();
  });

  // Exhibit 6 — ZK range proof
  document.querySelector<HTMLButtonElement>('#zk-setup')?.addEventListener('click', async () => {
    state.zk.generating = true;
    state.zk.honest = undefined;
    state.zk.malicious = undefined;
    rerender();
    await tick();
    state.zk.pk = paillierKeygen(512);
    state.zk.aux = setupRangeProofAux(512);
    state.zk.generating = false;
    rerender();
  });

  const runRangeProof = async (m: bigint, slot: 'honest' | 'malicious'): Promise<void> => {
    const { pk, aux } = state.zk;
    if (!pk || !aux) return;
    const { c, r } = paillierEncryptWithR(m, pk);
    const proof = await proveRange(m, r, c, pk, aux);
    const verdict = await verifyRange(proof, c, pk, aux);
    if (pk !== state.zk.pk || aux !== state.zk.aux || state.zk.generating) return; // a new setup replaced this run
    state.zk[slot] = { m, c, proof, verdict };
    rerender();
  };

  document
    .querySelector<HTMLButtonElement>('#zk-honest')
    ?.addEventListener('click', () => void runRangeProof(randomScalar(), 'honest'));

  document
    .querySelector<HTMLButtonElement>('#zk-malicious')
    ?.addEventListener('click', () => {
      // m ≈ N: the value a cheater would use to force the MtA wraparound.
      const pk = state.zk.pk;
      if (pk) void runRangeProof(pk.n - 1n, 'malicious');
    });

  document.querySelector<HTMLButtonElement>('#self-test')?.addEventListener('click', async () => {
    const { p1, p2, jointPub } = state.dkg;
    if (!p1 || !p2 || !jointPub) return;
    const total = 25;
    state.sign.selfTest = { pass: 0, total, running: true };
    rerender();
    await tick();
    let pass = 0;
    for (let i = 0; i < total; i += 1) {
      const digest = await sha256Bytes(`self-test message #${i} — ${state.sign.message}`);
      try {
        if (gg20Sign({ p1, p2, jointPub }, digest, false).verified) pass += 1;
      } catch {
        /* counts as failure */
      }
    }
    if (p1 !== state.dkg.p1 || p2 !== state.dkg.p2 || jointPub !== state.dkg.jointPub) return;
    state.sign.selfTest = { pass, total, running: false };
    rerender();
  });
};

rerender();
