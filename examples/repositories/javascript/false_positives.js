/**
 * Algorithm names in comments, JSDoc, strings, object keys, variable names and
 * function names -- with no cryptographic API call.
 *
 * Note the deliberate trap: `createHash` and `createHmac` are called on objects that
 * are NOT node:crypto. A scanner matching function names alone would report them. The
 * import table is what makes these non-findings: node:crypto is never imported here.
 *
 * EXPECTED FINDINGS: zero.
 */

// crypto.createHash('md5') was removed in v3.
// const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
// TODO: migrate jwt.sign({}, key, { algorithm: 'RS256' }) to ES256.

const ALGORITHM_LABELS = {
  RSA: 'RSA',
  ECDSA: 'ECDSA',
  AES: 'AES-256-GCM',
  MD5: 'MD5 (forbidden)',
  SHA256withRSA: 'RSA with SHA-256',
};

const SUPPORTED_JWT_ALGORITHMS = ['RS256', 'ES256', 'HS256', 'EdDSA'];

const DEPRECATION_NOTES = `
Deprecated in this service:
  MD5, SHA-1, DES, 3DES, RC4
Use SHA-256, SHA-3 or AES-256-GCM instead.
`;

const MIGRATION_TICKET = 'CRYPTO-1234: replace SHA256withRSA in the token service';

// Variable names that read like cryptography.
const rsaMigrationOwner = 'platform-security';
const ecdsaRolloutPercentage = 45;
const md5LegacyFlag = false;
const sha256ColumnName = 'content_sha256';
const aesConfigPath = '/etc/app/aes.conf';

/** Formats a policy string. Mentions RSA; performs no cryptography. */
function describeRsaPolicy(minimumBits) {
  return `RSA keys must be at least ${minimumBits} bits`;
}

/** String membership test, not a cryptographic operation. */
function isAlgorithmSupported(name) {
  return SUPPORTED_JWT_ALGORITHMS.includes(name);
}

/** Named 'sign' and signs nothing. */
function signOff(approver) {
  return `approved by ${approver}`;
}

/** Named 'verify' and verifies arithmetic. */
function verifyInvoiceTotal(expected, actual) {
  return expected === actual;
}

/** Contains 'with' between words -- must not parse as a composite token. */
function connectWithRetry(attempts = 3) {
  return attempts > 0;
}

/**
 * The trap: these look exactly like node:crypto calls, but the object is a local
 * helper rather than the crypto module.
 *
 * NOTE: node:crypto IS imported below, and used genuinely elsewhere in the codebase.
 * That is deliberate. An earlier version of this file omitted the import, which meant
 * a scanner gating only on "is node:crypto imported anywhere in this file" passed the
 * control by accident. Requiring the *receiver* to be the crypto module is what
 * actually suppresses these, and this import is what tests it.
 */
// eslint-disable-next-line @typescript-eslint/no-var-requires
const nodeCrypto = require('node:crypto');

const fakeCrypto = {
  createHash: (algorithm) => ({ update: () => ({ digest: () => algorithm }) }),
  createHmac: (algorithm) => ({ update: () => ({ digest: () => algorithm }) }),
  createCipheriv: (algorithm) => ({ update: () => algorithm, final: () => '' }),
};

function notReallyHashing(data) {
  return fakeCrypto.createHash('sha256').update(data).digest();
}

function notReallyHmac(key, data) {
  return fakeCrypto.createHmac('sha256', key).update(data).digest();
}

function notReallyEncrypting(data) {
  return fakeCrypto.createCipheriv('aes-256-gcm').update(data);
}

/** A logger that happens to expose a createHash method. Not cryptography. */
const logger = {
  createHash: (label) => `log:${label}`,
  createHmac: (label) => `log:${label}`,
};

function labelForAudit(name) {
  return logger.createHash(name);
}

function auditTag(name) {
  return logger.createHmac(name);
}

/** A class named after an algorithm. Holds metadata only. */
class EcdsaKeyMetadata {
  constructor(curveName = 'P-256') {
    this.curveName = curveName;
  }

  summary() {
    return `ECDSA key on ${this.curveName}`;
  }
}

/** A cache keyed by digests computed elsewhere. */
class Sha256Cache {
  constructor() {
    this.bySha256 = new Map();
  }

  get(sha256) {
    return this.bySha256.get(sha256);
  }
}

module.exports = {
  nodeCrypto, logger, labelForAudit, auditTag,
  ALGORITHM_LABELS, SUPPORTED_JWT_ALGORITHMS, DEPRECATION_NOTES, MIGRATION_TICKET,
  describeRsaPolicy, isAlgorithmSupported, signOff, verifyInvoiceTotal,
  connectWithRetry, notReallyHashing, notReallyHmac, notReallyEncrypting,
  EcdsaKeyMetadata, Sha256Cache,
};
