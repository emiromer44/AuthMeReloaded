'use strict';

const bcrypt = require('bcryptjs');
const { isValidBcryptHash, randomString } = require('./utils');

const BCRYPT_BASE64_CHARS = './ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const BYTES_IN_SALT = 16;
const SALT_LENGTH_ENCODED = 22;

/**
 * Encodes 16 raw bytes into BCrypt's 22-char radix-64 representation.
 * Matches OpenBSD / at.favre.lib.crypto.bcrypt Radix64Encoder.
 * @param {Buffer} bytes
 * @returns {string}
 */
function encodeBcryptSalt(bytes) {
  if (bytes.length !== BYTES_IN_SALT) {
    throw new RangeError(`BCrypt raw salt must be ${BYTES_IN_SALT} bytes, got ${bytes.length}`);
  }
  let out = '';
  let off = 0;
  while (off < bytes.length) {
    let c1 = bytes[off++] & 0xff;
    out += BCRYPT_BASE64_CHARS[(c1 >> 2) & 0x3f];
    c1 = (c1 & 0x03) << 4;
    if (off >= bytes.length) {
      out += BCRYPT_BASE64_CHARS[c1 & 0x3f];
      break;
    }
    let c2 = bytes[off++] & 0xff;
    c1 |= (c2 >> 4) & 0x0f;
    out += BCRYPT_BASE64_CHARS[c1 & 0x3f];
    c1 = (c2 & 0x0f) << 2;
    if (off >= bytes.length) {
      out += BCRYPT_BASE64_CHARS[c1 & 0x3f];
      break;
    }
    c2 = bytes[off++] & 0xff;
    c1 |= (c2 >> 6) & 0x03;
    out += BCRYPT_BASE64_CHARS[c1 & 0x3f];
    out += BCRYPT_BASE64_CHARS[c2 & 0x3f];
  }
  return out;
}

function formatCost(cost) {
  if (!Number.isInteger(cost) || cost < 4 || cost > 31) {
    throw new RangeError(`BCrypt cost factor must be an integer between 4 and 31, got ${cost}`);
  }
  return cost < 10 ? `0${cost}` : String(cost);
}

/**
 * Builds a full BCrypt salt string (`$2a$10$...` or `$2y$10$...`) from either:
 * - undefined/null: random salt with given version & cost
 * - full 29+ char BCrypt salt/hash (`$2a$10$...`)
 * - 22-char radix-64 encoded salt
 * - 16-byte raw salt (string or Buffer)
 * @param {string} version - '2a' or '2y'
 * @param {number} cost
 * @param {string|Buffer|undefined} salt
 * @returns {string}
 */
function resolveBcryptSalt(version, cost, salt) {
  const prefix = `$${version}$${formatCost(cost)}$`;
  if (salt === undefined || salt === null) {
    return bcrypt.genSaltSync(cost).replace(/^\$2[aby]\$/, `$${version}$`);
  }
  if (Buffer.isBuffer(salt)) {
    return prefix + encodeBcryptSalt(salt);
  }
  if (typeof salt !== 'string') {
    throw new TypeError('BCrypt salt must be a string or Buffer');
  }
  if (/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{22}/.test(salt)) {
    return salt.slice(0, 29);
  }
  if (salt.length === SALT_LENGTH_ENCODED && /^[./A-Za-z0-9]{22}$/.test(salt)) {
    return prefix + salt;
  }
  const rawBuf = Buffer.from(salt, 'utf8');
  if (rawBuf.length === BYTES_IN_SALT) {
    return prefix + encodeBcryptSalt(rawBuf);
  }
  throw new Error(
    `Invalid BCrypt salt: expected 16 raw bytes, 22-char encoded salt, or full $2*$ salt string`
  );
}

function hashBcrypt(password, version = '2a', cost = 10, salt) {
  const resolvedSalt = resolveBcryptSalt(version, cost, salt);
  return bcrypt.hashSync(password, resolvedSalt);
}

function compareBcrypt(password, hash) {
  if (!isValidBcryptHash(hash)) {
    return false;
  }
  try {
    return bcrypt.compareSync(password, hash);
  } catch {
    return false;
  }
}

function generateBcryptSalt() {
  return randomString.generateLowerUpper(BYTES_IN_SALT);
}

module.exports = {
  BYTES_IN_SALT,
  SALT_LENGTH_ENCODED,
  encodeBcryptSalt,
  resolveBcryptSalt,
  hashBcrypt,
  compareBcrypt,
  generateBcryptSalt
};
