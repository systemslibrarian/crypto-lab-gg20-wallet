// Pure GG20 threshold-ECDSA core — no DOM, no styling. Imported by the UI
// (main.ts) and exercised directly by the test suite (test/gg20.test.ts).
//
// This is a faithful 2-of-2 GG20 signer: real secp256k1 arithmetic, real
// Paillier homomorphic encryption, real MtA share conversion. The full private
// key x = x₁ + x₂ and the full nonce k = k₁ + k₂ are NEVER reconstructed.
import { secp256k1 } from '@noble/curves/secp256k1.js';

export type PaillierKeyPair = {
  p: bigint;
  q: bigint;
  n: bigint;
  nsq: bigint;
  g: bigint;
  lambda: bigint;
  mu: bigint;
};

// One signer in the 2-of-2 wallet. Holds an additive key share xᵢ and a
// long-term Paillier keypair. cX is Encᵢ(xᵢ) published once at DKG and reused
// during every signing — the only thing the other party ever sees of xᵢ.
export type Party = {
  x: bigint;
  X: string; // xᵢ·G compressed hex
  paillier: PaillierKeyPair;
  cX: bigint; // Enc_pkᵢ(xᵢ)
  commitment: string; // H(Xᵢ), revealed before Xᵢ
};

// GG18/GG20 Phase 5 — the in-protocol consistency checks. These are what turn
// "the signature happened not to verify" into "the protocol detected a
// deviation", and they are computed here rather than narrated.
//
// Two point identities that an honest run satisfies. A party that used a γᵢ in
// the MtA phase other than the one behind its Γᵢ breaks both, provided that it
// then reports its own points truthfully:
//
//   5A:  Σ kᵢ·R = G      because Σkᵢ = k and an honest R is k⁻¹·G
//   5C:  Σ σᵢ·R = X      because Σσᵢ = k·x and an honest R is k⁻¹·G
//
// Each party computes kᵢ·R and σᵢ·R locally and broadcasts only the resulting
// curve point; recovering kᵢ or σᵢ from one is a discrete log. So these run
// without reconstructing k, x, or σ anywhere — the same property the rest of
// the protocol maintains.
//
// On their own they are weaker than GG20's check. A party that waits for the
// other point can answer G − k₁·R and X − σ₁·R, and both sums then hold whatever
// it did before (`fakePoints` in gg20Sign does exactly this). GG20 asks for a ZK
// proof with each broadcast point, tied to the MtA ciphertexts, which rules that
// out; further proofs in its blame phase name the deviating party. Neither is
// implemented here; Exhibit 7 describes them.
export type Phase5Checks = {
  /** Σ kᵢ·R, compressed hex. Must equal G. */
  kR: string;
  kROk: boolean;
  /** Σ σᵢ·R, compressed hex. Must equal the joint public key X. */
  sigmaR: string;
  sigmaROk: boolean;
  ok: boolean;
};

// Everything produced by one run of the GG20 signing protocol. Each field is
// labelled with which party physically holds it, so the UI can prove the full
// secret is never assembled in one place.
export type SignResult = {
  cheat: boolean;
  /** Party 2 answered Phase 5 with points made from Party 1's, not from its own shares. */
  fakePoints: boolean;
  Gamma1: string;
  Gamma2: string;
  delta1: bigint; // P1's additive share of δ = k·γ
  delta2: bigint; // P2's additive share of δ
  delta: bigint; // revealed: δ = k·γ
  sigma1: bigint; // P1's additive share of σ = k·x  (never leaves P1)
  sigma2: bigint; // P2's additive share of σ          (never leaves P2)
  R: string; // R = δ⁻¹·Γ  = k⁻¹·G
  r: bigint;
  checks: Phase5Checks;
} & ({
  abortReason: string;
  s1?: never;
  s2?: never;
  s?: never;
  signatureHex?: never;
  verified?: never;
} | {
  abortReason?: undefined;
  s1: bigint;
  s2: bigint;
  s: bigint;
  signatureHex: string;
  verified: boolean;
});

export const ORDER = secp256k1.Point.Fn.ORDER;
export const BASE = secp256k1.Point.BASE;
export const HALF_ORDER = ORDER >> 1n;

// Production GG20 uses ≥2048-bit Paillier. We use 1024-bit (two 512-bit primes)
// so in-browser keygen stays fast while the modulus is still large enough for a
// *faithful* MtA: cross products kᵢ·γⱼ < ORDER² < 2⁵¹² plus the 2⁵¹² blinding
// term never wrap modulo n ≈ 2¹⁰²⁴. A 64-bit toy modulus (as in many demos)
// physically cannot hold these products — which is why those demos fake the
// signing step. This one does not.
export const PAILLIER_PRIME_BITS = 512;
export const MTA_BLIND_BITS = 512;

const textEncoder = new TextEncoder();

export const hex = (bytes: Uint8Array): string =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

export const hexToBytes = (v: string): Uint8Array => {
  if (v.length % 2 !== 0) throw new Error('hex length must be even');
  const out = new Uint8Array(v.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = Number.parseInt(v.slice(i * 2, i * 2 + 2), 16);
  return out;
};

export const to32Hex = (x: bigint): string => x.toString(16).padStart(64, '0');
export const mod = (a: bigint, n: bigint): bigint => ((a % n) + n) % n;

const egcd = (a: bigint, b: bigint): { g: bigint; x: bigint; y: bigint } => {
  if (b === 0n) return { g: a, x: 1n, y: 0n };
  const { g, x, y } = egcd(b, a % b);
  return { g, x: y, y: x - (a / b) * y };
};

export const modInv = (a: bigint, n: bigint): bigint => {
  const { g, x } = egcd(mod(a, n), n);
  if (g !== 1n) throw new Error('inverse does not exist');
  return mod(x, n);
};

export const gcd = (a: bigint, b: bigint): bigint => {
  let x = a;
  let y = b;
  while (y !== 0n) {
    const t = x % y;
    x = y;
    y = t;
  }
  return x;
};

const lcm = (a: bigint, b: bigint): bigint => (a / gcd(a, b)) * b;

export const modPow = (base: bigint, exp: bigint, n: bigint): bigint => {
  let b = mod(base, n);
  let e = exp;
  let out = 1n;
  while (e > 0n) {
    if (e & 1n) out = mod(out * b, n);
    b = mod(b * b, n);
    e >>= 1n;
  }
  return out;
};

// ---------- Cryptographic randomness ----------

export const randBits = (bits: number): bigint => {
  const bytes = Math.ceil(bits / 8);
  const arr = crypto.getRandomValues(new Uint8Array(bytes));
  let x = 0n;
  for (const byte of arr) x = (x << 8n) | BigInt(byte);
  return x >> BigInt(bytes * 8 - bits);
};

export const randBelow = (n: bigint): bigint => {
  const bits = n.toString(2).length;
  let r = randBits(bits);
  while (r >= n) r = randBits(bits);
  return r;
};

export const randomScalar = (): bigint => mod(BigInt(`0x${hex(secp256k1.utils.randomSecretKey())}`), ORDER);

// ---------- Prime generation (Miller–Rabin) ----------

const SMALL_PRIMES: bigint[] = (() => {
  const sieve: boolean[] = new Array(1000).fill(true);
  const primes: bigint[] = [];
  for (let i = 2; i < 1000; i += 1) {
    if (!sieve[i]) continue;
    primes.push(BigInt(i));
    for (let j = i * i; j < 1000; j += i) sieve[j] = false;
  }
  return primes;
})();

export const isProbablePrime = (n: bigint, rounds = 24): boolean => {
  if (n < 2n) return false;
  for (const p of SMALL_PRIMES) {
    if (n === p) return true;
    if (n % p === 0n) return false;
  }
  let d = n - 1n;
  let s = 0n;
  while ((d & 1n) === 0n) {
    d >>= 1n;
    s += 1n;
  }
  for (let i = 0; i < rounds; i += 1) {
    const a = 2n + randBelow(n - 3n);
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    let witnessed = true;
    for (let r = 1n; r < s; r += 1n) {
      x = mod(x * x, n);
      if (x === n - 1n) {
        witnessed = false;
        break;
      }
    }
    if (witnessed) return false;
  }
  return true;
};

const genPrime = (bits: number): bigint => {
  for (;;) {
    let candidate = randBits(bits);
    candidate |= 1n; // odd
    candidate |= 1n << BigInt(bits - 1); // full bit length
    if (isProbablePrime(candidate)) return candidate;
  }
};

// ---------- Paillier ----------

export const paillierKeygen = (bits: number): PaillierKeyPair => {
  const p = genPrime(bits);
  let q = genPrime(bits);
  while (q === p) q = genPrime(bits);
  const n = p * q;
  const nsq = n * n;
  const g = n + 1n; // standard simplification
  const lambda = lcm(p - 1n, q - 1n);
  const lOfG = (modPow(g, lambda, nsq) - 1n) / n;
  const mu = modInv(lOfG, n);
  return { p, q, n, nsq, g, lambda, mu };
};

// Encrypt and also return the randomness r — needed as a witness by the range
// proof (Enc(m) = (1+N)^m · r^N mod N²).
export const paillierEncryptWithR = (m: bigint, key: PaillierKeyPair): { c: bigint; r: bigint } => {
  let r = randBelow(key.n - 1n) + 1n;
  while (gcd(r, key.n) !== 1n) r = randBelow(key.n - 1n) + 1n;
  const gm = modPow(key.g, mod(m, key.n), key.nsq);
  const rn = modPow(r, key.n, key.nsq);
  return { c: mod(gm * rn, key.nsq), r };
};

export const paillierEncrypt = (m: bigint, key: PaillierKeyPair): bigint =>
  paillierEncryptWithR(m, key).c;

export const paillierDecrypt = (c: bigint, key: PaillierKeyPair): bigint => {
  const x = modPow(c, key.lambda, key.nsq);
  const lx = (x - 1n) / key.n;
  return mod(lx * key.mu, key.n);
};

// MtA — Multiplicative-to-Additive share conversion, the heart of GG20.
//
// The encryptor owns `key` and a secret `encSecret`; the exponentiator owns a
// secret `expSecret`. They end up holding additive shares (alpha, beta) with
//     alpha + beta ≡ encSecret · expSecret   (mod ORDER)
// and neither learns the other's secret.
//
//  1. Encryptor publishes  c = Enc(encSecret)         (reused from DKG if given)
//  2. Exponentiator picks blind β', returns  c^expSecret · Enc(β')
//                                           = Enc(encSecret·expSecret + β')
//  3. Encryptor decrypts → alpha = encSecret·expSecret + β'   (no wrap mod n)
//  4. Exponentiator keeps beta = -β'
//
// No wrap-around: encSecret·expSecret < ORDER² < 2⁵¹² and β' < 2⁵¹², so the sum
// is < 2⁵¹³ ≪ n ≈ 2¹⁰²⁴, and the additive relation holds over the integers.
export const mta = (
  encSecret: bigint,
  expSecret: bigint,
  key: PaillierKeyPair,
  precomputedEnc?: bigint
): { alpha: bigint; beta: bigint } => {
  const enc = precomputedEnc ?? paillierEncrypt(mod(encSecret, key.n), key);
  const blind = randBits(MTA_BLIND_BITS);
  const c = mod(modPow(enc, mod(expSecret, key.n), key.nsq) * paillierEncrypt(blind, key), key.nsq);
  const alpha = mod(paillierDecrypt(c, key), ORDER);
  const beta = mod(-blind, ORDER);
  return { alpha, beta };
};

// Every intermediate value of a single MtA run, so a UI can *show* how a
// multiplicative pair (a, b) becomes an additive pair (α, β) with α+β = a·b.
// This is the genuine MtA computation (same identities as `mta` above), just
// with the ciphertexts and blind surfaced instead of discarded. Nothing here is
// faked: `check` recomputes a·b independently and compares to α+β.
export type MtaTrace = {
  a: bigint; // P1's secret (the value being encrypted)
  b: bigint; // P2's secret (the exponent)
  encA: bigint; // Enc_pk1(a), sent P1 → P2
  blind: bigint; // β' picked by P2 (P2's private blinding value)
  cReply: bigint; // Enc(a·b + β') = encA^b · Enc(β'), sent P2 → P1
  alpha: bigint; // P1 decrypts cReply → a·b + β'   (P1's additive share)
  beta: bigint; // P2 keeps −β'                      (P2's additive share)
  product: bigint; // a·b  (recomputed independently, for the reveal)
  sum: bigint; // α + β mod ORDER (must equal product)
  check: boolean; // α + β ≡ a·b  (mod ORDER)
};

// `blindBits` defaults to the production MTA_BLIND_BITS; a UI may pass a smaller
// value ONLY to keep the displayed numbers readable — the algebra is identical.
export const mtaTrace = (
  a: bigint,
  b: bigint,
  key: PaillierKeyPair,
  blindBits: number = MTA_BLIND_BITS
): MtaTrace => {
  const encA = paillierEncrypt(mod(a, key.n), key); // P1 encrypts a under its own key
  const blind = randBits(blindBits); // β' — P2's private blind
  // P2 homomorphically computes Enc(a·b + β') using the two Paillier identities:
  //   encA^b  = Enc(a·b)   (scalar-multiply-under-encryption)
  //   · Enc(β') = Enc(a·b + β')  (add-under-encryption)
  const cReply = mod(modPow(encA, mod(b, key.n), key.nsq) * paillierEncrypt(blind, key), key.nsq);
  const alpha = mod(paillierDecrypt(cReply, key), ORDER); // P1 decrypts → a·b + β'
  const beta = mod(-blind, ORDER); // P2 keeps −β'
  const product = mod(a * b, ORDER);
  const sum = mod(alpha + beta, ORDER);
  return { a, b, encA, blind, cReply, alpha, beta, product, sum, check: sum === product };
};

// ---------- secp256k1 helpers ----------

export const scalarToPointHex = (x: bigint): string => hex(BASE.multiply(x).toBytes(true));

type CurvePoint = ReturnType<typeof secp256k1.Point.fromHex>;

// Scalar multiply that tolerates a zero scalar (noble rejects it) by returning
// the identity. Only reachable with negligible probability, but the Phase-5
// checks must not throw where the protocol would simply abort.
const mulSafe = (P: CurvePoint, s: bigint): CurvePoint => {
  const k = mod(s, ORDER);
  return k === 0n ? secp256k1.Point.ZERO : P.multiply(k);
};

// The identity has no compressed SEC1 encoding; label it rather than throw.
const pointHexSafe = (P: CurvePoint): string => {
  try {
    return hex(P.toBytes(true));
  } catch {
    return 'point at infinity';
  }
};
export const pointX = (pointHex: string): bigint => mod(secp256k1.Point.fromHex(pointHex).toAffine().x, ORDER);
export const pointAddHex = (aHex: string, bHex: string): string =>
  hex(secp256k1.Point.fromHex(aHex).add(secp256k1.Point.fromHex(bHex)).toBytes(true));

export const sha256Bytes = async (input: string): Promise<Uint8Array> =>
  new Uint8Array(await crypto.subtle.digest('SHA-256', textEncoder.encode(input)));
export const sha256Hex = async (input: string): Promise<string> => hex(await sha256Bytes(input));

export const verifySignature = (signatureHex: string, digest: Uint8Array, pubHex: string): boolean =>
  secp256k1.verify(hexToBytes(signatureHex), digest, hexToBytes(pubHex), { prehash: false });

// ---------- GG20 distributed key generation (one party) ----------

export const makeParty = async (): Promise<Party> => {
  const x = randomScalar();
  const X = scalarToPointHex(x);
  const paillier = paillierKeygen(PAILLIER_PRIME_BITS);
  const cX = paillierEncrypt(mod(x, paillier.n), paillier);
  const commitment = await sha256Hex(X);
  return { x, X, paillier, cX, commitment };
};

// ---------- GG20 threshold signing (2-of-2, faithful) ----------
//
// Produces a standard secp256k1 signature over `digest`. The full private key
// x = x₁ + x₂ and the full nonce k = k₁ + k₂ are NEVER reconstructed anywhere.
//
// Nonce inversion trick: instead of R = k·G (which would force inverting a
// shared secret), GG20 sets R = δ⁻¹·Γ where Γ = γ·G and δ = k·γ, giving
// R = (kγ)⁻¹·γ·G = k⁻¹·G. So the effective ECDSA nonce is k⁻¹ and
//     s = Σ sᵢ = Σ (e·kᵢ + r·σᵢ) = e·k + r·k·x = k·(e + r·x).
export const gg20Sign = (
  d: { p1: Party; p2: Party; jointPub: string },
  digest: Uint8Array,
  cheat = false,
  fakePoints = false
): SignResult => {
  const { p1, p2 } = d;

  // Round 1 — each party samples nonce shares kᵢ, γᵢ and publishes Γᵢ = γᵢ·G.
  // GG20 first broadcasts a hash commitment to Γᵢ and opens it only once δ is
  // known; that commitment is left out here, and Exhibit 4 says so.
  const k1 = randomScalar();
  const g1 = randomScalar();
  const k2 = randomScalar();
  const g2 = randomScalar();
  const Gamma1 = BASE.multiply(g1);
  // A cheating P2 commits to γ₂+1 but uses γ₂ in the MtA below — an inconsistency
  // GG20's consistency checks are designed to catch.
  const g2Reveal = cheat ? mod(g2 + 1n, ORDER) : g2;
  const Gamma2 = BASE.multiply(g2Reveal);

  // Round 2a — MtA over Paillier for δ = k·γ = (k₁+k₂)(γ₁+γ₂).
  //   local: k₁γ₁ (P1), k₂γ₂ (P2);  cross terms via MtA.
  const k1g2 = mta(k1, g2, p1.paillier); // P1 encrypts k₁, P2 raises to γ₂
  const k2g1 = mta(k2, g1, p2.paillier); // P2 encrypts k₂, P1 raises to γ₁
  const delta1 = mod(k1 * g1 + k1g2.alpha + k2g1.beta, ORDER);
  const delta2 = mod(k2 * g2 + k1g2.beta + k2g1.alpha, ORDER);
  const delta = mod(delta1 + delta2, ORDER);

  // Round 2b — MtA for σ = k·x = (k₁+k₂)(x₁+x₂), reusing the DKG ciphertexts
  // Enc(x₁), Enc(x₂). xᵢ is only ever touched homomorphically — never revealed.
  const x1k2 = mta(p1.x, k2, p1.paillier, p1.cX); // P2 raises P1's published Enc(x₁) to k₂
  const x2k1 = mta(p2.x, k1, p2.paillier, p2.cX); // P1 raises P2's published Enc(x₂) to k₁
  const sigma1 = mod(k1 * p1.x + x1k2.alpha + x2k1.beta, ORDER);
  const sigma2 = mod(k2 * p2.x + x1k2.beta + x2k1.alpha, ORDER);

  if (delta === 0n) throw new Error('δ = k·γ collapsed to 0 (negligible) — restart signing');

  // Round 3 — reveal δ, derive R = δ⁻¹·Γ = k⁻¹·G, then each party computes sᵢ.
  const Gamma = Gamma1.add(Gamma2);
  const R = Gamma.multiply(modInv(delta, ORDER));
  const Rhex = hex(R.toBytes(true));
  const r = pointX(Rhex);
  if (r === 0n) throw new Error('r = 0 (negligible) — restart signing');

  // Check both identities before computing any signature share.
  const jointPubPoint = secp256k1.Point.fromHex(d.jointPub);
  const kR1 = mulSafe(R, k1);
  const sigmaR1 = mulSafe(R, sigma1);
  // A dishonest P2 that sees P1's points first can send whatever makes the sums right.
  const kR2 = fakePoints ? BASE.subtract(kR1) : mulSafe(R, k2);
  const sigmaR2 = fakePoints ? jointPubPoint.subtract(sigmaR1) : mulSafe(R, sigma2);
  const kRPoint = kR1.add(kR2);
  const sigmaRPoint = sigmaR1.add(sigmaR2);
  const kROk = kRPoint.equals(BASE);
  const sigmaROk = sigmaRPoint.equals(jointPubPoint);
  const checks: Phase5Checks = {
    kR: pointHexSafe(kRPoint),
    kROk,
    sigmaR: pointHexSafe(sigmaRPoint),
    sigmaROk,
    ok: kROk && sigmaROk
  };

  const transcript = {
    cheat, fakePoints, Gamma1: hex(Gamma1.toBytes(true)), Gamma2: hex(Gamma2.toBytes(true)),
    delta1, delta2, delta, sigma1, sigma2, R: Rhex, r, checks
  };
  if (!checks.ok) {
    const failed = [
      ...(kROk ? [] : ['Σ kᵢ·R ≠ G — the revealed Γ does not match the γ used in MtA, so R is not k⁻¹·G']),
      ...(sigmaROk ? [] : ['Σ σᵢ·R ≠ X — the σ shares do not multiply out to k·x against this R'])
    ];
    return {
      ...transcript,
      abortReason: `Phase-5 consistency check failed: ${failed.join('; ')}. No signature shares were produced. Identifying the deviating party requires additional proofs (Exhibit 7).`
    };
  }

  const e = mod(BigInt(`0x${hex(digest)}`), ORDER);
  const s1 = mod(e * k1 + r * sigma1, ORDER);
  const s2 = mod(e * k2 + r * sigma2, ORDER);
  let s = mod(s1 + s2, ORDER);
  if (s === 0n) throw new Error('s = 0 (negligible) — restart signing');
  if (s > HALF_ORDER) s = ORDER - s; // canonical low-S encoding

  const signatureHex = `${to32Hex(r)}${to32Hex(s)}`;
  const verified = verifySignature(signatureHex, digest, d.jointPub);

  return { ...transcript, s1, s2, s, signatureHex, verified };
};

// ---------- ZK range proof for MtA (real, runnable) ----------
//
// In this standalone GG18-style teaching proof, the honest prover uses m in [0, q). The verifier below checks a response bound,
// challenge consistency, and two equations; acceptance does NOT certify that
// exact witness interval. In particular a constructed transcript for m=q passes.
// Wider extraction bounds require the published protocol's setup and soundness
// assumptions; no such theorem is claimed for this scaled-down teaching variant.
// See GG18 revision 2021-12-17: https://eprint.iacr.org/2019/114
// and Alpha-Rays (2021-12-14): https://eprint.iacr.org/2021/1621
// Prover: alpha in [0,q³), rho in [0,q*Ntilde), gamma in [0,q³*Ntilde).
// s1=e*m+alpha is an integer response, not the plaintext.
// Verifier checks 0<=s1<=q³, e=H(N,c,z,u,w) mod q, and the
// Paillier and auxiliary commitment equations. Honest proving can very rarely
// exceed the response bound; the inequality q²+q³<=q³ would be false.
export const RANGE_BOUND = ORDER * ORDER * ORDER; // q³

export type RangeProofAux = { nTilde: bigint; h1: bigint; h2: bigint };

export type RangeProof = {
  z: bigint;
  u: bigint;
  w: bigint;
  s: bigint;
  s1: bigint;
  s2: bigint;
  e: bigint;
};

// Trusted setup of the auxiliary modulus. In production this is run by the
// verifier (or a trusted dealer) so the prover never learns λ = log_{h₁}(h₂);
// soundness rests on that. Here we generate and discard λ.
export const setupRangeProofAux = (bits = PAILLIER_PRIME_BITS): RangeProofAux => {
  const nTilde = genPrime(bits) * genPrime(bits);
  let f = randBelow(nTilde);
  while (gcd(f, nTilde) !== 1n) f = randBelow(nTilde);
  const h1 = mod(f * f, nTilde); // a quadratic residue, generates a large subgroup
  const lambda = randBelow(nTilde); // discarded — prover must not know it
  const h2 = modPow(h1, lambda, nTilde);
  return { nTilde, h1, h2 };
};

const rangeChallenge = async (
  n: bigint,
  c: bigint,
  z: bigint,
  u: bigint,
  w: bigint
): Promise<bigint> => {
  const digest = await sha256Hex(
    `${n.toString(16)}|${c.toString(16)}|${z.toString(16)}|${u.toString(16)}|${w.toString(16)}`
  );
  return mod(BigInt(`0x${digest}`), ORDER);
};

export const proveRange = async (
  m: bigint,
  r: bigint,
  c: bigint,
  pk: PaillierKeyPair,
  aux: RangeProofAux
): Promise<RangeProof> => {
  const { nTilde, h1, h2 } = aux;
  const alpha = randBelow(RANGE_BOUND);
  const rho = randBelow(ORDER * nTilde);
  const gamma = randBelow(RANGE_BOUND * nTilde);
  let beta = randBelow(pk.n - 1n) + 1n;
  while (gcd(beta, pk.n) !== 1n) beta = randBelow(pk.n - 1n) + 1n;

  const z = mod(modPow(h1, m, nTilde) * modPow(h2, rho, nTilde), nTilde);
  const u = mod(modPow(pk.g, alpha, pk.nsq) * modPow(beta, pk.n, pk.nsq), pk.nsq);
  const w = mod(modPow(h1, alpha, nTilde) * modPow(h2, gamma, nTilde), nTilde);

  const e = await rangeChallenge(pk.n, c, z, u, w);
  const s = mod(modPow(r, e, pk.n) * beta, pk.n);
  const s1 = e * m + alpha; // over the integers — large s₁ reveals a large m
  const s2 = e * rho + gamma;
  return { z, u, w, s, s1, s2, e };
};

export type RangeVerdict = {
  ok: boolean;
  /** (1) 0 ≤ s₁ ≤ q³ — response bound (not an exact plaintext bound). */
  rangeOk: boolean;
  /** (2) e = H(N,c,z,u,w) mod q — Fiat–Shamir binding. */
  challengeOk: boolean;
  /** (3) (1+N)^s₁·s^N ≡ u·c^e (mod N²) — ties the proof to the ciphertext. */
  paillierOk: boolean;
  /** (4) h₁^s₁·h₂^s₂ ≡ w·z^e (mod Ñ) — ties the proof to the commitment. */
  commitmentOk: boolean;
  reason: string;
};

// All four checks are evaluated on every call — deliberately, with no early
// return. The teaching point of the out-of-range run is that a cheater's
// *algebra* is impeccable and only the range bound rejects them; short-
// circuiting on check (1) would leave that claim asserted instead of shown.
export const verifyRange = async (
  proof: RangeProof,
  c: bigint,
  pk: PaillierKeyPair,
  aux: RangeProofAux
): Promise<RangeVerdict> => {
  const { nTilde, h1, h2 } = aux;
  const { z, u, w, s, s1, s2, e } = proof;

  // (1) Range bound.
  const rangeOk = s1 >= 0n && s1 <= RANGE_BOUND;
  // (2) Fiat–Shamir consistency.
  const challengeOk = (await rangeChallenge(pk.n, c, z, u, w)) === e;
  // (3) Paillier relation.
  const paillierOk =
    mod(modPow(pk.g, s1, pk.nsq) * modPow(s, pk.n, pk.nsq), pk.nsq) ===
    mod(u * modPow(c, e, pk.nsq), pk.nsq);
  // (4) Commitment relation.
  const commitmentOk =
    mod(modPow(h1, s1, nTilde) * modPow(h2, s2, nTilde), nTilde) ===
    mod(w * modPow(z, e, nTilde), nTilde);

  const ok = rangeOk && challengeOk && paillierOk && commitmentOk;

  let reason: string;
  if (ok) {
    reason = 'all four checks passed: response bound, challenge consistency and both equations hold. This does not certify the exact plaintext interval [0, q).';
  } else if (!rangeOk && challengeOk && paillierOk && commitmentOk) {
    reason = `rejected by the RANGE BOUND ALONE: s₁ has ${s1.toString(2).length} bits against a q³ bound of ${RANGE_BOUND.toString(2).length}. Checks (2)–(4) all passed — the cheater's algebra is valid, which is exactly why the bound has to exist.`;
  } else {
    const broken = [
      ...(rangeOk ? [] : ['(1) range bound 0 ≤ s₁ ≤ q³']),
      ...(challengeOk ? [] : ['(2) Fiat–Shamir challenge — the proof was tampered with']),
      ...(paillierOk ? [] : ['(3) Paillier relation (1+N)^s₁·s^N ≠ u·c^e']),
      ...(commitmentOk ? [] : ['(4) commitment relation h₁^s₁·h₂^s₂ ≠ w·z^e'])
    ];
    reason = `rejected — failed ${broken.join(', ')}.`;
  }

  return { ok, rangeOk, challengeOk, paillierOk, commitmentOk, reason };
};
