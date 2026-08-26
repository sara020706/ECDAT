/**
 * TypeScript false-positive control.
 *
 * Algorithm names appear in interfaces, type unions, enums, generics, const
 * assertions, decorators, comments, JSDoc and string literals. None of it is a
 * cryptographic call. Type-level mentions are the interesting case here: a union type
 * `'RSA' | 'ECDSA'` is a *type*, and a scanner walking the tree must not treat a type
 * annotation as usage.
 *
 * EXPECTED FINDINGS: zero.
 */

// crypto.createHash('md5') -- removed in v3.
// const signer = createSign('RSA-SHA256');
// TODO: replace jwt.sign(payload, key, { algorithm: 'RS256' }) with ES256.

/** A union of algorithm *names*, at the type level. */
export type SignatureAlgorithmName = 'RS256' | 'ES256' | 'HS256' | 'PS256' | 'EdDSA';

export type HashName = 'md5' | 'sha1' | 'sha256' | 'sha512' | 'sha3-256';

export type CipherTransformation = 'AES/GCM/NoPadding' | 'DESede/CBC/PKCS5Padding';

export interface CryptoPolicy {
  readonly signatureAlgorithm: SignatureAlgorithmName;
  readonly forbiddenHashes: readonly HashName[];
  readonly minimumRsaKeySize: number;
  readonly preferredAesMode: 'GCM' | 'CBC';
  readonly legacyTransformation?: CipherTransformation;
}

export enum AlgorithmLabel {
  Rsa = 'RSA',
  Ecdsa = 'ECDSA',
  Aes = 'AES',
  Md5 = 'MD5',
  Sha1 = 'SHA-1',
  MlKem = 'ML-KEM',
}

export const DEFAULT_POLICY: CryptoPolicy = {
  signatureAlgorithm: 'RS256',
  forbiddenHashes: ['md5', 'sha1'],
  minimumRsaKeySize: 3072,
  preferredAesMode: 'GCM',
  legacyTransformation: 'AES/GCM/NoPadding',
} as const;

export const SUPPORTED_ALGORITHMS = [
  'RSA',
  'ECDSA',
  'SHA256withRSA',
  'aes-256-gcm',
  'ML-KEM-768',
] as const;

export const MIGRATION_TICKET = 'CRYPTO-1234: replace SHA256withRSA in the token service';

// Variable names that read like cryptography.
export const rsaMigrationOwner = 'platform-security';
export const ecdsaRolloutPercentage: number = 45;
export const md5LegacyFlag: boolean = false;
export const sha256ColumnName = 'content_sha256';

/** Formats a policy. Mentions RSA; performs no cryptography. */
export function describeRsaPolicy(policy: CryptoPolicy): string {
  return `RSA keys must be at least ${policy.minimumRsaKeySize} bits`;
}

/** Type guard over a name. Not a cryptographic operation. */
export function isSupportedAlgorithm(name: string): name is SignatureAlgorithmName {
  return (SUPPORTED_ALGORITHMS as readonly string[]).includes(name);
}

/** Named 'sign'; signs nothing. */
export function signOff(approver: string): string {
  return `approved by ${approver}`;
}

/** Named 'verify'; verifies arithmetic. */
export function verifyInvoiceTotal(expected: number, actual: number): boolean {
  return expected === actual;
}

/** Contains 'with' between words -- must not parse as a composite token. */
export function connectWithRetry(attempts = 3): boolean {
  return attempts > 0;
}

/** Generic named after a digest. Computes nothing. */
export class Sha256Cache<T> {
  private readonly bySha256 = new Map<string, T>();

  get(sha256: string): T | undefined {
    return this.bySha256.get(sha256);
  }

  set(sha256: string, value: T): void {
    this.bySha256.set(sha256, value);
  }
}

/** The trap: node:crypto is never imported, so these are not crypto calls. */
const fakeCrypto = {
  createHash: (algorithm: HashName) => ({
    update: (_: string) => ({ digest: (_enc: string) => algorithm }),
  }),
  createSign: (algorithm: string) => ({
    update: (_: string) => undefined,
    sign: (_key: string) => algorithm,
  }),
};

export function notReallyHashing(data: string): string {
  return fakeCrypto.createHash('sha256').update(data).digest('hex');
}

export function notReallySigning(data: string, key: string): string {
  const signer = fakeCrypto.createSign('RSA-SHA256');
  signer.update(data);
  return signer.sign(key);
}

/** An abstract declaration mentioning algorithms in its signature only. */
export abstract class AbstractSigner {
  abstract algorithm: SignatureAlgorithmName;
  abstract sign(payload: string): Promise<string>;
}
