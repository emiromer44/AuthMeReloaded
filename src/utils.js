'use strict';

const crypto = require('crypto');

const CHARS = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
const NUM_INDEX = 10;
const LOWER_ALPHANUMERIC_INDEX = 36;
const HEX_MAX_INDEX = 16;

function generateString(length, maxIndex) {
  if (!Number.isInteger(length) || length < 0) {
    throw new RangeError(`Salt length must be a non-negative integer, got ${length}`);
  }
  let result = '';
  for (let i = 0; i < length; i++) {
    result += CHARS[crypto.randomInt(maxIndex)];
  }
  return result;
}

/**
 * RandomStringUtils equivalents from AuthMeReloaded.
 */
const randomString = {
  /** [0-9a-z] */
  generate(length) {
    return generateString(length, LOWER_ALPHANUMERIC_INDEX);
  },
  /** [0-9a-f] */
  generateHex(length) {
    return generateString(length, HEX_MAX_INDEX);
  },
  /** [0-9] */
  generateNum(length) {
    return generateString(length, NUM_INDEX);
  },
  /** [0-9a-zA-Z] */
  generateLowerUpper(length) {
    return generateString(length, CHARS.length);
  }
};

function digestHex(algorithm, input, encoding = 'utf8') {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), encoding);
  return crypto.createHash(algorithm).update(buf).digest('hex');
}

function md5(message) {
  return digestHex('md5', message, 'utf8');
}

function sha1(message) {
  return digestHex('sha1', message, 'utf8');
}

function sha256(message) {
  return digestHex('sha256', message, 'utf8');
}

function sha512(message) {
  return digestHex('sha512', message, 'utf8');
}

/**
 * Encodes a string matching Java's String.getBytes("ASCII") (non-ASCII > 0x7f becomes 0x3f '?').
 * @param {string} str
 * @returns {Buffer}
 */
function toJavaAsciiBytes(str) {
  const len = str.length;
  const buf = Buffer.allocUnsafe(len);
  for (let i = 0; i < len; i++) {
    const code = str.charCodeAt(i);
    buf[i] = code <= 0x7f ? code : 0x3f;
  }
  return buf;
}

/**
 * Encodes a string matching Java's String.getBytes("ISO-8859-1") (chars > 0xff become 0x3f '?').
 * @param {string} str
 * @returns {Buffer}
 */
function toJavaLatin1Bytes(str) {
  const len = str.length;
  const buf = Buffer.allocUnsafe(len);
  for (let i = 0; i < len; i++) {
    const code = str.charCodeAt(i);
    buf[i] = code <= 0xff ? code : 0x3f;
  }
  return buf;
}

/**
 * Constant-time string comparison matching HashUtils.isEqual.
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
function isEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') {
    return false;
  }
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Matches HashUtils.isValidBcryptHash.
 * @param {string} hash
 * @returns {boolean}
 */
function isValidBcryptHash(hash) {
  return typeof hash === 'string' && hash.length === 60 && hash.slice(0, 2) === '$2';
}

module.exports = {
  randomString,
  md5,
  sha1,
  sha256,
  sha512,
  toJavaAsciiBytes,
  toJavaLatin1Bytes,
  isEqual,
  isValidBcryptHash
};
