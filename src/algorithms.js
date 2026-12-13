'use strict';

const crypto = require('crypto');
const { argon2i, argon2d, argon2id } = require('@noble/hashes/argon2.js');
const { Type } = require('./types');
const {
  randomString,
  md5,
  sha1,
  sha256,
  sha512,
  toJavaAsciiBytes,
  isEqual,
  isValidBcryptHash
} = require('./utils');
const { whirlpool } = require('./whirlpool');
const {
  SALT_LENGTH_ENCODED,
  hashBcrypt,
  compareBcrypt,
  generateBcryptSalt
} = require('./bcryptHelper');
const {
  wordpressHash,
  wordpressVerify,
  phpbbVerifySaltedMd5,
  phpbbPlainMd5
} = require('./phpass');
const totp = require('./totp');

const ARGON2_DEFAULT_ITERATIONS = 2;
const ARGON2_DEFAULT_MEMORY = 65536;
const ARGON2_DEFAULT_PARALLELISM = 1;
const ARGON2_DEFAULT_SALT_LENGTH = 16;
const ARGON2_DEFAULT_HASH_LENGTH = 32;

const BCRYPT_DEFAULT_COST = 12; // AuthMe HooksSettings.BCRYPT_LOG2_ROUND default
const BCRYPT2Y_DEFAULT_COST = 10;
const PBKDF2_DEFAULT_ROUNDS = 10000;
const PBKDF2_DJANGO_DEFAULT_ITERATIONS = 24000;
const SALTED2MD5_DEFAULT_SALT_LENGTH = 8;

const XFBCRYPT_HASH_PATTERN = /"hash";s.*?"(.*?)"/;

function requireUsername(username, algoName) {
  if (typeof username !== 'string' || username.length === 0) {
    throw new Error(`${algoName} requires a non-empty username (pass it as 3rd argument or { username })`);
  }
}

function normalizeUsername(username, options) {
  if (options && options.lowercaseUsername === false) {
    return username;
  }
  return username.toLowerCase();
}

function b64NoPadEncode(buf) {
  return Buffer.from(buf).toString('base64').replace(/=+$/, '');
}

function b64NoPadDecode(str) {
  return Buffer.from(str, 'base64');
}

function parseArgon2Params(paramStr) {
  const result = {};
  for (const part of paramStr.split(',')) {
    const [k, v] = part.split('=');
    const num = Number.parseInt(v, 10);
    if (!Number.isFinite(num)) return null;
    result[k] = num;
  }
  if (!result.m || !result.t || !result.p) return null;
  return result;
}

const algorithms = {
  [Type.ARGON2]: {
    meta: {
      recommendation: 'RECOMMENDED',
      deprecated: false,
      saltType: 'TEXT',
      saltLength: ARGON2_DEFAULT_SALT_LENGTH,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt(options = {}) {
      const len = options.saltLength || ARGON2_DEFAULT_SALT_LENGTH;
      return b64NoPadEncode(crypto.randomBytes(len));
    },
    computeHash(password, salt, _username, options = {}) {
      const t = options.iterations ?? options.rounds ?? ARGON2_DEFAULT_ITERATIONS;
      const m = options.memory ?? ARGON2_DEFAULT_MEMORY;
      const p = options.parallelism ?? ARGON2_DEFAULT_PARALLELISM;
      const dkLen = options.hashLength ?? ARGON2_DEFAULT_HASH_LENGTH;

      let rawSalt;
      if (salt === undefined || salt === null) {
        rawSalt = crypto.randomBytes(ARGON2_DEFAULT_SALT_LENGTH);
      } else if (Buffer.isBuffer(salt)) {
        rawSalt = salt;
      } else {
        rawSalt = b64NoPadDecode(String(salt));
        if (rawSalt.length < 8) {
          rawSalt = Buffer.from(String(salt), 'utf8');
        }
      }

      const derived = argon2i(Buffer.from(password, 'utf8'), rawSalt, { t, m, p, dkLen });
      const hashStr = `$argon2i$v=19$m=${m},t=${t},p=${p}$${b64NoPadEncode(rawSalt)}$${b64NoPadEncode(derived)}`;
      return { hash: hashStr, salt: null };
    },
    comparePassword(password, hashed) {
      const hash = hashed.hash;
      if (typeof hash !== 'string') return false;
      const parts = hash.split('$');
      // ['', 'argon2i', 'v=19', 'm=65536,t=2,p=1', '<salt>', '<hash>']
      if (parts.length !== 6) return false;
      const variant = parts[1];
      const fn = variant === 'argon2i' ? argon2i : variant === 'argon2id' ? argon2id : variant === 'argon2d' ? argon2d : null;
      if (!fn) return false;

      const versionMatch = /^v=(\d+)$/.exec(parts[2]);
      const version = versionMatch ? Number.parseInt(versionMatch[1], 10) : 19;
      const params = parseArgon2Params(parts[3]);
      if (!params) return false;

      try {
        const saltBuf = b64NoPadDecode(parts[4]);
        const expectedBuf = b64NoPadDecode(parts[5]);
        if (saltBuf.length === 0 || expectedBuf.length === 0) return false;
        const derived = fn(Buffer.from(password, 'utf8'), saltBuf, {
          t: params.t,
          m: params.m,
          p: params.p,
          version,
          dkLen: expectedBuf.length
        });
        return crypto.timingSafeEqual(Buffer.from(derived), expectedBuf);
      } catch {
        return false;
      }
    }
  },

  [Type.BCRYPT]: {
    meta: {
      recommendation: 'RECOMMENDED',
      deprecated: false,
      saltType: 'TEXT',
      saltLength: SALT_LENGTH_ENCODED,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return generateBcryptSalt();
    },
    computeHash(password, salt, _username, options = {}) {
      const cost = options.rounds ?? options.cost ?? BCRYPT_DEFAULT_COST;
      return { hash: hashBcrypt(password, '2a', cost, salt), salt: null };
    },
    comparePassword(password, hashed) {
      return compareBcrypt(password, hashed.hash);
    }
  },

  [Type.BCRYPT2Y]: {
    meta: {
      recommendation: 'RECOMMENDED',
      deprecated: false,
      saltType: 'TEXT',
      saltLength: SALT_LENGTH_ENCODED,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return generateBcryptSalt();
    },
    computeHash(password, salt, _username, options = {}) {
      const cost = options.rounds ?? options.cost ?? BCRYPT2Y_DEFAULT_COST;
      return { hash: hashBcrypt(password, '2y', cost, salt), salt: null };
    },
    comparePassword(password, hashed) {
      return compareBcrypt(password, hashed.hash);
    }
  },

  [Type.CMW]: {
    meta: {
      recommendation: 'DO_NOT_USE',
      deprecated: false,
      saltType: 'NONE',
      saltLength: null,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return null;
    },
    computeHash(password) {
      return { hash: md5(sha1(password)), salt: null };
    },
    comparePassword(password, hashed) {
      return isEqual(hashed.hash, md5(sha1(password)));
    }
  },

  [Type.CRAZYCRYPT1]: {
    meta: {
      recommendation: 'DO_NOT_USE',
      deprecated: false,
      saltType: 'USERNAME',
      saltLength: null,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: true
    },
    generateSalt() {
      return null;
    },
    computeHash(password, _salt, username, options = {}) {
      requireUsername(username, 'CRAZYCRYPT1');
      const name = normalizeUsername(username, options);
      const text = `ÜÄaeut//&/=I ${password}7421€547${name}__+IÄIH§%NK ${password}`;
      // Replicates CrazyCrypt1.java: md.update(text.getBytes(UTF_8), 0, text.length())
      const utf8Bytes = Buffer.from(text, 'utf8').subarray(0, text.length);
      const digest = crypto.createHash('sha512').update(utf8Bytes).digest('hex');
      return { hash: digest, salt: null };
    },
    comparePassword(password, hashed, username, options = {}) {
      if (typeof username !== 'string' || username.length === 0) return false;
      const computed = this.computeHash(password, null, username, options).hash;
      return isEqual(hashed.hash, computed);
    }
  },

  [Type.IPB3]: {
    meta: {
      recommendation: 'ACCEPTABLE',
      deprecated: false,
      saltType: 'TEXT',
      saltLength: 5,
      hasSeparateSalt: true,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return randomString.generateHex(5);
    },
    computeHash(password, salt) {
      const usedSalt = salt ?? this.generateSalt();
      return { hash: md5(md5(usedSalt) + md5(password)), salt: usedSalt };
    },
    comparePassword(password, hashed) {
      if (typeof hashed.salt !== 'string') return false;
      return isEqual(hashed.hash, md5(md5(hashed.salt) + md5(password)));
    }
  },

  [Type.IPB4]: {
    meta: {
      recommendation: 'DOES_NOT_WORK',
      deprecated: false,
      saltType: 'TEXT',
      saltLength: SALT_LENGTH_ENCODED,
      hasSeparateSalt: true,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return generateBcryptSalt();
    },
    computeHash(password, salt) {
      let hash;
      if (salt !== undefined && salt !== null) {
        if (typeof salt !== 'string' || !/^[./A-Za-z0-9]{22}$/.test(salt)) {
          throw new Error(`Cannot parse hash with salt '${salt}'`);
        }
        hash = hashBcrypt(password, '2a', 13, salt);
      } else {
        hash = hashBcrypt(password, '2a', 13);
      }
      const extractedSalt = hash.slice(7, 29);
      return { hash, salt: extractedSalt };
    },
    comparePassword(password, hashed) {
      return compareBcrypt(password, hashed.hash);
    }
  },

  [Type.JOOMLA]: {
    meta: {
      recommendation: 'ACCEPTABLE',
      deprecated: false,
      saltType: 'TEXT',
      saltLength: 32,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return randomString.generateHex(32);
    },
    computeHash(password, salt) {
      const usedSalt = salt ?? this.generateSalt();
      return { hash: `${md5(password + usedSalt)}:${usedSalt}`, salt: null };
    },
    comparePassword(password, hashed) {
      if (typeof hashed.hash !== 'string') return false;
      const parts = hashed.hash.split(':');
      if (parts.length !== 2) return false;
      return isEqual(hashed.hash, `${md5(password + parts[1])}:${parts[1]}`);
    }
  },

  [Type.MD5VB]: {
    meta: {
      recommendation: 'ACCEPTABLE',
      deprecated: false,
      saltType: 'TEXT',
      saltLength: 16,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return randomString.generateHex(16);
    },
    computeHash(password, salt) {
      const usedSalt = salt ?? this.generateSalt();
      return { hash: `$MD5vb$${usedSalt}$${md5(md5(password) + usedSalt)}`, salt: null };
    },
    comparePassword(password, hashed) {
      if (typeof hashed.hash !== 'string') return false;
      const parts = hashed.hash.split('$');
      if (parts.length !== 4 || parts[1] !== 'MD5vb') return false;
      return isEqual(hashed.hash, `$MD5vb$${parts[2]}$${md5(md5(password) + parts[2])}`);
    }
  },

  [Type.MYBB]: {
    meta: {
      recommendation: 'ACCEPTABLE',
      deprecated: false,
      saltType: 'TEXT',
      saltLength: 8,
      hasSeparateSalt: true,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return randomString.generateLowerUpper(8);
    },
    computeHash(password, salt) {
      const usedSalt = salt ?? this.generateSalt();
      return { hash: md5(md5(usedSalt) + md5(password)), salt: usedSalt };
    },
    comparePassword(password, hashed) {
      if (typeof hashed.salt !== 'string') return false;
      return isEqual(hashed.hash, md5(md5(hashed.salt) + md5(password)));
    }
  },

  [Type.PBKDF2]: {
    meta: {
      recommendation: 'RECOMMENDED',
      deprecated: false,
      saltType: 'TEXT',
      saltLength: 16,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return randomString.generateHex(16);
    },
    computeHash(password, salt, _username, options = {}) {
      const usedSalt = salt ?? this.generateSalt();
      const configuredRounds = options.rounds ?? options.iterations ?? PBKDF2_DEFAULT_ROUNDS;
      const rounds = configuredRounds > 0 ? configuredRounds : PBKDF2_DEFAULT_ROUNDS;
      const derived = crypto
        .pbkdf2Sync(Buffer.from(password, 'utf8'), Buffer.from(usedSalt, 'utf8'), rounds, 64, 'sha256')
        .toString('hex')
        .toUpperCase();
      return { hash: `pbkdf2_sha256$${rounds}$${usedSalt}$${derived}`, salt: null };
    },
    comparePassword(password, hashed) {
      if (typeof hashed.hash !== 'string') return false;
      const parts = hashed.hash.split('$');
      if (parts.length !== 4 || parts[0] !== 'pbkdf2_sha256') return false;
      if (!/^\d+$/.test(parts[1])) return false;
      const iterations = Number.parseInt(parts[1], 10);
      if (!Number.isFinite(iterations) || iterations <= 0) return false;
      const salt = parts[2];
      if (!/^[0-9a-fA-F]+$/.test(parts[3]) || parts[3].length % 2 !== 0) return false;
      const expected = Buffer.from(parts[3], 'hex');
      const derived = crypto.pbkdf2Sync(
        Buffer.from(password, 'utf8'),
        Buffer.from(salt, 'utf8'),
        iterations,
        expected.length,
        'sha256'
      );
      return crypto.timingSafeEqual(derived, expected);
    }
  },

  [Type.PBKDF2DJANGO]: {
    meta: {
      recommendation: 'ACCEPTABLE',
      deprecated: false,
      saltType: 'TEXT',
      saltLength: 12,
      hasSeparateSalt: false,
      asciiRestricted: true,
      requiresUsername: false
    },
    generateSalt() {
      return randomString.generateHex(12);
    },
    computeHash(password, salt, _username, options = {}) {
      const usedSalt = salt ?? this.generateSalt();
      const iterations = options.rounds ?? options.iterations ?? PBKDF2_DJANGO_DEFAULT_ITERATIONS;
      const derived = crypto
        .pbkdf2Sync(toJavaAsciiBytes(password), Buffer.from(usedSalt, 'utf8'), iterations, 32, 'sha256')
        .toString('base64');
      return { hash: `pbkdf2_sha256$${iterations}$${usedSalt}$${derived}`, salt: null };
    },
    comparePassword(password, hashed) {
      if (typeof hashed.hash !== 'string') return false;
      const parts = hashed.hash.split('$');
      if (parts.length !== 4 || parts[0] !== 'pbkdf2_sha256') return false;
      if (!/^\d+$/.test(parts[1])) return false;
      const iterations = Number.parseInt(parts[1], 10);
      if (!Number.isFinite(iterations) || iterations <= 0) return false;
      try {
        const expected = Buffer.from(parts[3], 'base64');
        if (expected.length === 0) return false;
        const derived = crypto.pbkdf2Sync(
          toJavaAsciiBytes(password),
          Buffer.from(parts[2], 'utf8'),
          iterations,
          expected.length,
          'sha256'
        );
        return crypto.timingSafeEqual(derived, expected);
      } catch {
        return false;
      }
    }
  },

  [Type.PHPBB]: {
    meta: {
      recommendation: 'ACCEPTABLE',
      deprecated: false,
      saltType: 'TEXT',
      saltLength: SALT_LENGTH_ENCODED,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return generateBcryptSalt();
    },
    computeHash(password, salt, _username, options = {}) {
      const cost = options.rounds ?? options.cost ?? BCRYPT2Y_DEFAULT_COST;
      return { hash: hashBcrypt(password, '2y', cost, salt), salt: null };
    },
    comparePassword(password, hashed) {
      const hash = hashed.hash;
      if (typeof hash !== 'string') return false;
      if (isValidBcryptHash(hash)) {
        return compareBcrypt(password, hash);
      }
      if (hash.length === 34) {
        return phpbbVerifySaltedMd5(password, hash);
      }
      return isEqual(hash, phpbbPlainMd5(password));
    }
  },

  [Type.PHPFUSION]: {
    meta: {
      recommendation: 'DO_NOT_USE',
      deprecated: false,
      saltType: 'TEXT',
      saltLength: 12,
      hasSeparateSalt: true,
      asciiRestricted: true,
      requiresUsername: false
    },
    generateSalt() {
      return randomString.generateHex(12);
    },
    computeHash(password, salt) {
      const usedSalt = salt ?? this.generateSalt();
      const keyString = sha1(usedSalt);
      const hmac = crypto
        .createHmac('sha256', Buffer.from(keyString, 'utf8'))
        .update(toJavaAsciiBytes(password))
        .digest('hex');
      return { hash: hmac, salt: usedSalt };
    },
    comparePassword(password, hashed) {
      if (typeof hashed.salt !== 'string') return false;
      return isEqual(hashed.hash, this.computeHash(password, hashed.salt).hash);
    }
  },

  [Type.ROYALAUTH]: {
    meta: {
      recommendation: 'DO_NOT_USE',
      deprecated: false,
      saltType: 'NONE',
      saltLength: null,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return null;
    },
    computeHash(password) {
      let cur = password;
      for (let i = 0; i < 25; i++) {
        cur = sha512(cur);
      }
      return { hash: cur, salt: null };
    },
    comparePassword(password, hashed) {
      return isEqual(hashed.hash, this.computeHash(password).hash);
    }
  },

  [Type.SALTED2MD5]: {
    meta: {
      recommendation: 'ACCEPTABLE',
      deprecated: false,
      saltType: 'TEXT',
      saltLength: SALTED2MD5_DEFAULT_SALT_LENGTH,
      hasSeparateSalt: true,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt(options = {}) {
      const len = options.saltLength ?? SALTED2MD5_DEFAULT_SALT_LENGTH;
      return randomString.generateHex(len);
    },
    computeHash(password, salt, _username, options = {}) {
      const usedSalt = salt ?? this.generateSalt(options);
      return { hash: md5(md5(password) + usedSalt), salt: usedSalt };
    },
    comparePassword(password, hashed) {
      if (typeof hashed.salt !== 'string') return false;
      return isEqual(hashed.hash, md5(md5(password) + hashed.salt));
    }
  },

  [Type.SALTEDSHA512]: {
    meta: {
      recommendation: 'RECOMMENDED',
      deprecated: false,
      saltType: 'TEXT',
      saltLength: 32,
      hasSeparateSalt: true,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return randomString.generateHex(32);
    },
    computeHash(password, salt) {
      const usedSalt = salt ?? this.generateSalt();
      return { hash: sha512(password + usedSalt), salt: usedSalt };
    },
    comparePassword(password, hashed) {
      if (typeof hashed.salt !== 'string') return false;
      return isEqual(hashed.hash, sha512(password + hashed.salt));
    }
  },

  [Type.SHA256]: {
    meta: {
      recommendation: 'RECOMMENDED',
      deprecated: false,
      saltType: 'TEXT',
      saltLength: 16,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return randomString.generateHex(16);
    },
    computeHash(password, salt) {
      const usedSalt = salt ?? this.generateSalt();
      return { hash: `$SHA$${usedSalt}$${sha256(sha256(password) + usedSalt)}`, salt: null };
    },
    comparePassword(password, hashed) {
      if (typeof hashed.hash !== 'string') return false;
      const parts = hashed.hash.split('$');
      if (parts.length !== 4 || parts[1] !== 'SHA') return false;
      return isEqual(hashed.hash, `$SHA$${parts[2]}$${sha256(sha256(password) + parts[2])}`);
    }
  },

  [Type.SMF]: {
    meta: {
      recommendation: 'DO_NOT_USE',
      deprecated: false,
      saltType: 'USERNAME',
      saltLength: 4,
      hasSeparateSalt: true,
      asciiRestricted: false,
      requiresUsername: true
    },
    generateSalt() {
      return randomString.generate(4);
    },
    computeHash(password, salt, username) {
      requireUsername(username, 'SMF');
      const usedSalt = salt ?? this.generateSalt();
      return { hash: sha1(username.toLowerCase() + password), salt: usedSalt };
    },
    comparePassword(password, hashed, username) {
      if (typeof username !== 'string' || username.length === 0) return false;
      return isEqual(hashed.hash, sha1(username.toLowerCase() + password));
    }
  },

  [Type.TWO_FACTOR]: {
    meta: {
      recommendation: 'DOES_NOT_WORK',
      deprecated: false,
      saltType: 'NONE',
      saltLength: null,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return null;
    },
    computeHash() {
      return { hash: totp.generateSecret(), salt: null };
    },
    comparePassword(code, hashed, _username, options = {}) {
      return totp.verifyCode(hashed.hash, code, options.timestampMs, options.window);
    }
  },

  [Type.WBB3]: {
    meta: {
      recommendation: 'ACCEPTABLE',
      deprecated: false,
      saltType: 'TEXT',
      saltLength: 40,
      hasSeparateSalt: true,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return randomString.generateHex(40);
    },
    computeHash(password, salt) {
      const usedSalt = salt ?? this.generateSalt();
      return { hash: sha1(usedSalt + sha1(usedSalt + sha1(password))), salt: usedSalt };
    },
    comparePassword(password, hashed) {
      if (typeof hashed.salt !== 'string') return false;
      return isEqual(hashed.hash, sha1(hashed.salt + sha1(hashed.salt + sha1(password))));
    }
  },

  [Type.WBB4]: {
    meta: {
      recommendation: 'RECOMMENDED',
      deprecated: false,
      saltType: 'TEXT',
      saltLength: SALT_LENGTH_ENCODED,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return generateBcryptSalt();
    },
    computeHash(password, salt) {
      const usedSalt = salt !== undefined && salt !== null ? salt : crypto.randomBytes(16);
      const first = hashBcrypt(password, '2a', 8, usedSalt);
      const second = hashBcrypt(first, '2a', 8, first.slice(0, 29));
      return { hash: second, salt: null };
    },
    comparePassword(password, hashed) {
      const hash = hashed.hash;
      if (!isValidBcryptHash(hash)) return false;
      try {
        const saltPrefix = hash.slice(0, 29);
        const first = hashBcrypt(password, '2a', 8, saltPrefix);
        const second = hashBcrypt(first, '2a', 8, saltPrefix);
        return isEqual(hash, second);
      } catch {
        return false;
      }
    }
  },

  [Type.WORDPRESS]: {
    meta: {
      recommendation: 'ACCEPTABLE',
      deprecated: false,
      saltType: 'TEXT',
      saltLength: 9,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return null;
    },
    computeHash(password) {
      return { hash: wordpressHash(password), salt: null };
    },
    comparePassword(password, hashed) {
      return wordpressVerify(password, hashed.hash);
    }
  },

  [Type.XAUTH]: {
    meta: {
      recommendation: 'RECOMMENDED',
      deprecated: false,
      saltType: 'TEXT',
      saltLength: 12,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return randomString.generateHex(12);
    },
    computeHash(password, salt) {
      const usedSalt = salt ?? this.generateSalt();
      const hash = whirlpool(usedSalt + password).toLowerCase();
      const saltPos = password.length >= hash.length ? hash.length - 1 : password.length;
      return { hash: hash.slice(0, saltPos) + usedSalt + hash.slice(saltPos), salt: null };
    },
    comparePassword(password, hashed) {
      const hash = hashed.hash;
      if (typeof hash !== 'string') return false;
      const saltPos = password.length >= hash.length ? hash.length - 1 : password.length;
      if (saltPos + 12 > hash.length) return false;
      const salt = hash.slice(saltPos, saltPos + 12);
      return isEqual(hash, this.computeHash(password, salt).hash);
    }
  },

  [Type.XFBCRYPT]: {
    meta: {
      recommendation: 'RECOMMENDED',
      deprecated: false,
      saltType: 'TEXT',
      saltLength: SALT_LENGTH_ENCODED,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return generateBcryptSalt();
    },
    computeHash(password, salt, _username, options = {}) {
      const cost = options.rounds ?? options.cost ?? 10;
      return { hash: hashBcrypt(password, '2a', cost, salt), salt: null };
    },
    comparePassword(password, hashed) {
      let hash = hashed.hash;
      if (typeof hash === 'string' && hash.startsWith('a:1:')) {
        hash = getXfHashFromBlob(hash);
      }
      return compareBcrypt(password, hash);
    }
  },

  // Deprecated algorithms
  [Type.DOUBLEMD5]: {
    meta: {
      recommendation: 'DEPRECATED',
      deprecated: true,
      saltType: 'NONE',
      saltLength: null,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return null;
    },
    computeHash(password) {
      return { hash: md5(md5(password)), salt: null };
    },
    comparePassword(password, hashed) {
      return isEqual(hashed.hash, md5(md5(password)));
    }
  },

  [Type.MD5]: {
    meta: {
      recommendation: 'DEPRECATED',
      deprecated: true,
      saltType: 'NONE',
      saltLength: null,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return null;
    },
    computeHash(password) {
      return { hash: md5(password), salt: null };
    },
    comparePassword(password, hashed) {
      return isEqual(hashed.hash, md5(password));
    }
  },

  [Type.PLAINTEXT]: {
    meta: {
      recommendation: 'DEPRECATED',
      deprecated: true,
      saltType: 'NONE',
      saltLength: null,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return null;
    },
    computeHash(password) {
      return { hash: password, salt: null };
    },
    comparePassword(password, hashed) {
      return isEqual(hashed.hash, password);
    }
  },

  [Type.SHA1]: {
    meta: {
      recommendation: 'DEPRECATED',
      deprecated: true,
      saltType: 'NONE',
      saltLength: null,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return null;
    },
    computeHash(password) {
      return { hash: sha1(password), salt: null };
    },
    comparePassword(password, hashed) {
      return isEqual(hashed.hash, sha1(password));
    }
  },

  [Type.SHA512]: {
    meta: {
      recommendation: 'DEPRECATED',
      deprecated: true,
      saltType: 'NONE',
      saltLength: null,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return null;
    },
    computeHash(password) {
      return { hash: sha512(password), salt: null };
    },
    comparePassword(password, hashed) {
      return isEqual(hashed.hash, sha512(password));
    }
  },

  [Type.WHIRLPOOL]: {
    meta: {
      recommendation: 'DEPRECATED',
      deprecated: true,
      saltType: 'NONE',
      saltLength: null,
      hasSeparateSalt: false,
      asciiRestricted: false,
      requiresUsername: false
    },
    generateSalt() {
      return null;
    },
    computeHash(password) {
      return { hash: whirlpool(password), salt: null };
    },
    comparePassword(password, hashed) {
      return isEqual(hashed.hash, whirlpool(password));
    }
  }
};

function getXfHashFromBlob(blob) {
  const line = Buffer.isBuffer(blob) ? blob.toString('utf8') : String(blob);
  const match = XFBCRYPT_HASH_PATTERN.exec(line);
  return match ? match[1] : '*';
}

function serializeXfHash(hash) {
  return `a:1:{s:4:"hash";s:${hash.length}:"${hash}";}`;
}

module.exports = {
  algorithms,
  getXfHashFromBlob,
  serializeXfHash
};
