/**
 * node:crypto and crypto-js usage. Corpus positive cases.
 */

const crypto = require('node:crypto');
const { createHash, createHmac, generateKeyPairSync } = require('node:crypto');
const jwt = require('jsonwebtoken');
const CryptoJS = require('crypto-js');

// ---- Hashing -------------------------------------------------------------

function md5Digest(data) {
  return crypto.createHash('md5').update(data).digest('hex');
}

function sha1Digest(data) {
  return crypto.createHash('sha1').update(data).digest('hex');
}

function sha256Digest(data) {
  return createHash('sha256').update(data).digest('hex');
}

function sha512Digest(data) {
  return createHash('sha512').update(data).digest('hex');
}

function sha3Digest(data) {
  return createHash('sha3-256').update(data).digest('hex');
}

// ---- MAC -----------------------------------------------------------------

function hmacSha256(key, message) {
  return createHmac('sha256', key).update(message).digest('hex');
}

function hmacSha1(key, message) {
  return createHmac('sha1', key).update(message).digest('hex');
}

// ---- Symmetric encryption ------------------------------------------------

function aes256Gcm(key, iv, plaintext) {
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

function aes128Cbc(key, iv, plaintext) {
  const cipher = crypto.createCipheriv('aes-128-cbc', key, iv);
  return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

function tripleDes(key, iv, plaintext) {
  const cipher = crypto.createCipheriv('des-ede3-cbc', key, iv);
  return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

function chacha20(key, nonce, plaintext) {
  const cipher = crypto.createCipheriv('chacha20-poly1305', key, nonce);
  return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

function decryptAes(key, iv, ciphertext) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

// ---- Signatures ----------------------------------------------------------

function signRsaSha256(privateKey, payload) {
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(payload);
  return signer.sign(privateKey);
}

function verifyRsaSha256(publicKey, payload, signature) {
  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(payload);
  return verifier.verify(publicKey, signature);
}

function signSha1(privateKey, payload) {
  const signer = crypto.createSign('RSA-SHA1');
  signer.update(payload);
  return signer.sign(privateKey);
}

// ---- Key generation -----------------------------------------------------

function generateRsa2048() {
  return generateKeyPairSync('rsa', { modulusLength: 2048 });
}

function generateRsa4096() {
  return generateKeyPairSync('rsa', { modulusLength: 4096 });
}

function generateEcP256() {
  return generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
}

function generateEd25519() {
  return generateKeyPairSync('ed25519');
}

function generateX25519() {
  return generateKeyPairSync('x25519');
}

// ---- Key agreement -----------------------------------------------------

function ecdhP256() {
  return crypto.createECDH('prime256v1');
}

function ecdhSecp384() {
  return crypto.createECDH('secp384r1');
}

function diffieHellman() {
  return crypto.createDiffieHellman(2048);
}

// ---- KDF ---------------------------------------------------------------

function deriveKey(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 600000, 32, 'sha256');
}

function weakDeriveKey(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 1000, 32, 'sha1');
}

function scryptKey(password, salt) {
  return crypto.scryptSync(password, salt, 32);
}

// ---- JWT ---------------------------------------------------------------

function signToken(payload, key) {
  return jwt.sign(payload, key, { algorithm: 'RS256' });
}

function signTokenEs256(payload, key) {
  return jwt.sign(payload, key, { algorithm: 'ES256' });
}

function signTokenHs256(payload, secret) {
  return jwt.sign(payload, secret, { algorithm: 'HS256' });
}

function verifyToken(token, key) {
  return jwt.verify(token, key, { algorithms: ['RS256'] });
}

// ---- crypto-js ---------------------------------------------------------

function cryptoJsAes(message, passphrase) {
  return CryptoJS.AES.encrypt(message, passphrase).toString();
}

function cryptoJsMd5(message) {
  return CryptoJS.MD5(message).toString();
}

function cryptoJsSha256(message) {
  return CryptoJS.SHA256(message).toString();
}

function cryptoJsTripleDes(message, passphrase) {
  return CryptoJS.TripleDES.encrypt(message, passphrase).toString();
}

// ---- Ambiguous: algorithm chosen at runtime ---------------------------

function hashWithConfiguredAlgorithm(algorithm, data) {
  return crypto.createHash(algorithm).update(data).digest('hex');
}

function generateKeyFromConfig(type, bits) {
  return generateKeyPairSync(type, { modulusLength: bits });
}

module.exports = {
  md5Digest, sha1Digest, sha256Digest, sha512Digest, sha3Digest,
  hmacSha256, hmacSha1, aes256Gcm, aes128Cbc, tripleDes, chacha20, decryptAes,
  signRsaSha256, verifyRsaSha256, signSha1,
  generateRsa2048, generateRsa4096, generateEcP256, generateEd25519, generateX25519,
  ecdhP256, ecdhSecp384, diffieHellman,
  deriveKey, weakDeriveKey, scryptKey,
  signToken, signTokenEs256, signTokenHs256, verifyToken,
  cryptoJsAes, cryptoJsMd5, cryptoJsSha256, cryptoJsTripleDes,
  hashWithConfiguredAlgorithm, generateKeyFromConfig,
};
