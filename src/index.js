'use strict';

const { Type, HashAlgorithm, resolveType } = require('./types');
const { algorithms, getXfHashFromBlob, serializeXfHash } = require('./algorithms');
const { getQrBarcodeUrl, generateTotpCode } = require('./totp');
const { whirlpool } = require('./whirlpool');

function parseEncryptExtra(algo, extra) {
  let salt;
  let username;
  let options = {};

  if (typeof extra === 'string') {
    if (algo.meta.requiresUsername) {
      username = extra;
    } else {
      salt = extra;
    }
  } else if (Buffer.isBuffer(extra)) {
    salt = extra;
  } else if (typeof extra === 'number') {
    if (algo === algorithms[Type.SALTED2MD5]) {
      options = { saltLength: extra };
    } else {
      options = { rounds: extra };
    }
  } else if (extra && typeof extra === 'object') {
    options = extra;
    salt = extra.salt;
    username = extra.username ?? extra.name;
  }

  return { salt, username, options };
}

function parseVerifyArgs(algo, hashOrRecord, extra) {
  let hash;
  let salt;
  let username;
  let options = {};

  if (typeof hashOrRecord === 'string') {
    hash = hashOrRecord;
  } else if (hashOrRecord && typeof hashOrRecord === 'object') {
    hash = hashOrRecord.hash ?? hashOrRecord.password;
    salt = hashOrRecord.salt;
    username = hashOrRecord.username ?? hashOrRecord.name;
  }

  if (typeof extra === 'string') {
    if (algo.meta.requiresUsername) {
      username = extra;
    } else if (algo.meta.hasSeparateSalt) {
      salt = extra;
    } else {
      username = extra;
    }
  } else if (extra && typeof extra === 'object') {
    options = extra;
    if (extra.salt !== undefined) salt = extra.salt;
    if (extra.username !== undefined || extra.name !== undefined) {
      username = extra.username ?? extra.name;
    }
  }

  return { hashed: { hash, salt }, username, options };
}

/**
 * Computes the AuthMe hash record `{ hash, salt }` for any algorithm.
 * Matches AuthMe's `HashedPassword` database representation (`password` and `salt` columns).
 *
 * @param {string} type - Algorithm from `Type`
 * @param {string} [password=''] - Plaintext password
 * @param {string|number|Buffer|object} [extra] - Optional salt, username, rounds, or options object
 * @returns {{ hash: string, salt: string | null }}
 */
function computeHash(type, password = '', extra) {
  const key = resolveType(type);
  const algo = algorithms[key];
  if (key !== Type.TWO_FACTOR && typeof password !== 'string') {
    throw new TypeError('Password must be a string');
  }
  const { salt, username, options } = parseEncryptExtra(algo, extra);
  return algo.computeHash(password, salt, username, options);
}

/**
 * Encrypts (hashes) a password in the exact format AuthMeReloaded stores in its database.
 *
 * - For single-column algorithms (SHA256, BCRYPT, ARGON2, PBKDF2, etc.), returns the hash string
 *   unless `{ raw: true }` is passed in options.
 * - For separate-salt algorithms (MYBB, IPB3, IPB4, PHPFUSION, SALTED2MD5, SALTEDSHA512, SMF, WBB3),
 *   returns `{ hash, salt }` corresponding to the `password` and `salt` database columns.
 *
 * @param {string} type - Algorithm from `Type`
 * @param {string} [password=''] - Plaintext password
 * @param {string|number|Buffer|object} [extra] - Optional salt, username, rounds, or options object
 * @returns {string | { hash: string, salt: string | null }}
 */
function encrypt(type, password = '', extra) {
  const key = resolveType(type);
  const algo = algorithms[key];
  const { salt, username, options } = parseEncryptExtra(algo, extra);
  if (key !== Type.TWO_FACTOR && typeof password !== 'string') {
    throw new TypeError('Password must be a string');
  }
  const result = algo.computeHash(password, salt, username, options);
  if (options.raw === true || algo.meta.hasSeparateSalt) {
    return result;
  }
  return result.hash;
}

/**
 * Verifies a plaintext password against a stored AuthMe database hash (and optional salt/username).
 *
 * @param {string} type - Algorithm from `Type`
 * @param {string} password - Plaintext password (or 6-digit TOTP code for TWO_FACTOR)
 * @param {string | { hash?: string, password?: string, salt?: string | null }} hashOrRecord - Stored hash string or `{ hash, salt }` object
 * @param {string|object} [extra] - Separate salt, username, or options object
 * @returns {boolean}
 */
function verify(type, password, hashOrRecord, extra) {
  const key = resolveType(type);
  const algo = algorithms[key];
  if (typeof password !== 'string' && !(key === Type.TWO_FACTOR && typeof password === 'number')) {
    return false;
  }
  const { hashed, username, options } = parseVerifyArgs(algo, hashOrRecord, extra);
  if (typeof hashed.hash !== 'string' || hashed.hash.length === 0) {
    return false;
  }
  return Boolean(algo.comparePassword(password, hashed, username, options));
}

/**
 * Generates a random salt in the exact format used by the given AuthMe algorithm,
 * or `null` if the algorithm does not use an external/text salt.
 *
 * @param {string} type - Algorithm from `Type`
 * @param {object} [options] - Optional settings (e.g. `{ saltLength }` for SALTED2MD5 / ARGON2)
 * @returns {string | null}
 */
function generateSalt(type, options = {}) {
  const key = resolveType(type);
  return algorithms[key].generateSalt(options);
}

/**
 * Returns whether the algorithm stores its salt in a separate database `salt` column.
 *
 * @param {string} type - Algorithm from `Type`
 * @returns {boolean}
 */
function hasSeparateSalt(type) {
  const key = resolveType(type);
  return algorithms[key].meta.hasSeparateSalt;
}

/**
 * Returns metadata about a supported AuthMe algorithm.
 *
 * @param {string} type - Algorithm from `Type`
 */
function getAlgorithmInfo(type) {
  const key = resolveType(type);
  return {
    type: key,
    ...algorithms[key].meta
  };
}

/**
 * Lists all canonical algorithm names supported by this module.
 *
 * @returns {string[]}
 */
function listAlgorithms() {
  return Object.keys(algorithms);
}

const helpers = Object.freeze({
  twoFactor: Object.freeze({
    getQrBarcodeUrl,
    generateTotpCode
  }),
  xfBcrypt: Object.freeze({
    getHashFromBlob: getXfHashFromBlob,
    serializeHash: serializeXfHash
  }),
  whirlpool
});

/**
 * Main AuthMe class supporting both static calls (`AuthMe.encrypt(...)`)
 * and instance usage (`new AuthMe()`).
 */
class AuthMe {
  constructor(defaultOptions = {}) {
    this.defaultOptions = defaultOptions;
  }

  encrypt(type, password = '', extra) {
    const mergedExtra =
      extra === undefined && Object.keys(this.defaultOptions).length > 0
        ? this.defaultOptions
        : extra && typeof extra === 'object' && !Buffer.isBuffer(extra)
          ? { ...this.defaultOptions, ...extra }
          : extra;
    return encrypt(type, password, mergedExtra);
  }

  computeHash(type, password = '', extra) {
    const mergedExtra =
      extra === undefined && Object.keys(this.defaultOptions).length > 0
        ? this.defaultOptions
        : extra && typeof extra === 'object' && !Buffer.isBuffer(extra)
          ? { ...this.defaultOptions, ...extra }
          : extra;
    return computeHash(type, password, mergedExtra);
  }

  verify(type, password, hashOrRecord, extra) {
    return verify(type, password, hashOrRecord, extra);
  }

  compare(type, password, hashOrRecord, extra) {
    return verify(type, password, hashOrRecord, extra);
  }

  comparePassword(type, password, hashOrRecord, extra) {
    return verify(type, password, hashOrRecord, extra);
  }

  decrypt(type, password, hashOrRecord, extra) {
    return verify(type, password, hashOrRecord, extra);
  }

  decrpyt(type, password, hashOrRecord, extra) {
    return verify(type, password, hashOrRecord, extra);
  }

  generateSalt(type, options) {
    return generateSalt(type, options);
  }

  hasSeparateSalt(type) {
    return hasSeparateSalt(type);
  }

  getAlgorithmInfo(type) {
    return getAlgorithmInfo(type);
  }

  listAlgorithms() {
    return listAlgorithms();
  }
}

AuthMe.Type = Type;
AuthMe.HashAlgorithm = HashAlgorithm;
AuthMe.encrypt = encrypt;
AuthMe.computeHash = computeHash;
AuthMe.verify = verify;
AuthMe.compare = verify;
AuthMe.comparePassword = verify;
AuthMe.decrypt = verify;
AuthMe.decrpyt = verify;
AuthMe.generateSalt = generateSalt;
AuthMe.hasSeparateSalt = hasSeparateSalt;
AuthMe.getAlgorithmInfo = getAlgorithmInfo;
AuthMe.listAlgorithms = listAlgorithms;
AuthMe.helpers = helpers;

module.exports = {
  AuthMe,
  Type,
  HashAlgorithm,
  encrypt,
  computeHash,
  verify,
  compare: verify,
  comparePassword: verify,
  decrypt: verify,
  decrpyt: verify,
  generateSalt,
  hasSeparateSalt,
  getAlgorithmInfo,
  listAlgorithms,
  helpers
};
