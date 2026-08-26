/**
 * TypeScript crypto usage, deliberately loaded with TS-only syntax.
 *
 * Interfaces, type aliases, enums, generics, access modifiers, `as` assertions,
 * parameter properties, decorators and assertion signatures all appear here. The
 * JavaScript grammar produces ERROR nodes on every one of them, so this file is what
 * proves the dedicated TypeScript grammar is doing real work rather than being a
 * precaution.
 */

import { createHash, createHmac, createSign, generateKeyPairSync, webcrypto } from 'node:crypto';
import jwt from 'jsonwebtoken';

// ---- TS-only declarations that the JS grammar cannot parse ---------------

export interface SignerOptions {
  readonly algorithm: 'RSA-SHA256' | 'RSA-SHA512' | 'sha256';
  modulusLength?: number;
  namedCurve?: 'prime256v1' | 'secp384r1';
}

export type KeyPair = { publicKey: string; privateKey: string };

export enum HashAlgorithm {
  Md5 = 'md5',
  Sha1 = 'sha1',
  Sha256 = 'sha256',
  Sha512 = 'sha512',
}

type Digest<T extends string> = { readonly value: T; readonly length: number };

declare module 'legacy-crypto' {
  export function legacyHash(input: string): string;
}

// ---- Real crypto usage inside TS constructs ------------------------------

export class TokenSigner<T extends SignerOptions> {
  private readonly opts: T;

  constructor(opts: T, private readonly keyId: string = 'default') {
    this.opts = opts;
  }

  /** RSA signature with SHA-256, via a composite OpenSSL-style token. */
  public sign(payload: string, privateKey: string): Buffer {
    const signer = createSign('RSA-SHA256');
    signer.update(payload);
    return signer.sign(privateKey as string);
  }

  /** Weak digest inside a generic method. */
  public legacyFingerprint<U extends string>(value: U): string {
    return createHash('md5').update(value).digest('hex');
  }

  public strongFingerprint(value: string): string {
    return createHash('sha256').update(value).digest('hex');
  }

  public sha3Fingerprint(value: string): string {
    return createHash('sha3-512').update(value).digest('hex');
  }

  public authenticate(key: Buffer, message: string): string {
    return createHmac('sha256', key).update(message).digest('hex');
  }

  /** Key size stated as a literal inside a typed options object. */
  public static generateRsa(bits: number = 2048): KeyPair {
    return generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    }) as unknown as KeyPair;
  }

  public static generateEc(): KeyPair {
    return generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
    }) as unknown as KeyPair;
  }

  public static generateEd25519(): KeyPair {
    return generateKeyPairSync('ed25519') as unknown as KeyPair;
  }
}

/** Arrow function with a type annotation and a JWT call. */
export const issueToken = (payload: Record<string, unknown>, key: string): string =>
  jwt.sign(payload, key, { algorithm: 'RS256' });

export const issueEcToken = (payload: Record<string, unknown>, key: string): string =>
  jwt.sign(payload, key, { algorithm: 'ES256' });

/** Assertion signature -- TS-only syntax. */
export function assertKey(value: unknown): asserts value is string {
  if (typeof value !== 'string') {
    throw new TypeError('expected a key');
  }
}

/** WebCrypto through a typed wrapper. */
export async function webcryptoAesGcm(
  key: CryptoKey,
  iv: Uint8Array,
  data: Uint8Array,
): Promise<ArrayBuffer> {
  return webcrypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data);
}

export async function webcryptoRsaKeyPair(): Promise<CryptoKeyPair> {
  return webcrypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  ) as Promise<CryptoKeyPair>;
}

export async function webcryptoEcdh(): Promise<CryptoKeyPair> {
  return webcrypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-384' },
    true,
    ['deriveKey'],
  ) as Promise<CryptoKeyPair>;
}

/** Ambiguous: algorithm from a typed union, not a literal. */
export function hashWith(algorithm: HashAlgorithm, data: string): string {
  return createHash(algorithm).update(data).digest('hex');
}
