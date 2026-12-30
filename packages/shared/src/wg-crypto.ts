/**
 * Pure Client-Side Zero-Trust WireGuard Curve25519 Keypair Generator.
 * Uses native WebCrypto X25519 first, with a pure BigInt RFC 7748 Montgomery ladder fallback
 * so private keys NEVER need to be generated on or transmitted to the server.
 */

export interface WireGuardKeyPair {
  privateKey: string;
  publicKey: string;
}

const P25519 = (1n << 255n) - 19n;
const A24 = 121665n;

function mod(n: bigint): bigint {
  const r = n % P25519;
  return r >= 0n ? r : r + P25519;
}

function modPow(base: bigint, exp: bigint): bigint {
  let result = 1n;
  let b = mod(base);
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) result = mod(result * b);
    b = mod(b * b);
    e >>= 1n;
  }
  return result;
}

function x25519ScalarBaseMult(clampedPriv: Uint8Array): Uint8Array {
  let k = 0n;
  for (let i = 0; i < 32; i++) {
    k |= BigInt(clampedPriv[i]) << (8n * BigInt(i));
  }

  const x1 = 9n;
  let x2 = 1n;
  let z2 = 0n;
  let x3 = x1;
  let z3 = 1n;
  let swap = 0n;

  for (let t = 254n; t >= 0n; t--) {
    const kt = (k >> t) & 1n;
    swap ^= kt;
    if (swap === 1n) {
      [x2, x3] = [x3, x2];
      [z2, z3] = [z3, z2];
    }
    swap = kt;

    const A = mod(x2 + z2);
    const AA = mod(A * A);
    const B = mod(x2 - z2);
    const BB = mod(B * B);
    const E = mod(AA - BB);
    const C = mod(x3 + z3);
    const D = mod(x3 - z3);
    const DA = mod(D * A);
    const CB = mod(C * B);
    x3 = mod((DA + CB) * (DA + CB));
    z3 = mod(x1 * mod((DA - CB) * (DA - CB)));
    x2 = mod(AA * BB);
    z2 = mod(E * (AA + mod(A24 * E)));
  }

  if (swap === 1n) {
    [x2, x3] = [x3, x2];
    [z2, z3] = [z3, z2];
  }

  const res = mod(x2 * modPow(z2, P25519 - 2n));
  const out = new Uint8Array(32);
  let cur = res;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(cur & 0xffn);
    cur >>= 8n;
  }
  return out;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64UrlToBytes(b64url: string): Uint8Array {
  const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  const raw = atob(padded);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) {
    out[i] = raw.charCodeAt(i);
  }
  return out;
}

export async function generateLocalWireGuardKeyPair(): Promise<WireGuardKeyPair> {
  try {
    if (typeof crypto !== 'undefined' && crypto.subtle) {
      const subtle = crypto.subtle as unknown as {
        generateKey(
          alg: { name: string },
          extractable: boolean,
          usages: string[],
        ): Promise<{ privateKey: unknown; publicKey: unknown }>;
        exportKey(fmt: 'jwk', key: unknown): Promise<{ d?: string; x?: string }>;
      };
      const kp = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
      const jwk = await subtle.exportKey('jwk', kp.privateKey);
      if (jwk.d && jwk.x) {
        const privBytes = base64UrlToBytes(jwk.d);
        const pubBytes = base64UrlToBytes(jwk.x);
        if (privBytes.length === 32 && pubBytes.length === 32) {
          return {
            privateKey: bytesToBase64(privBytes),
            publicKey: bytesToBase64(pubBytes),
          };
        }
      }
    }
  } catch {
    // Fallback to deterministic RFC 7748 Curve25519 clamping + Montgomery ladder
  }

  const priv = new Uint8Array(32);
  crypto.getRandomValues(priv);
  priv[0] &= 248;
  priv[31] = (priv[31] & 127) | 64;
  const pub = x25519ScalarBaseMult(priv);
  return {
    privateKey: bytesToBase64(priv),
    publicKey: bytesToBase64(pub),
  };
}
