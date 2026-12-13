'use strict';

/**
 * All password hashing / encryption algorithms supported by AuthMeReloaded.
 * Mirrors fr.xephi.authme.security.HashAlgorithm (plus XENFORO alias for XFBCRYPT).
 */
const Type = Object.freeze({
  ARGON2: 'ARGON2',
  BCRYPT: 'BCRYPT',
  BCRYPT2Y: 'BCRYPT2Y',
  CMW: 'CMW',
  CRAZYCRYPT1: 'CRAZYCRYPT1',
  IPB3: 'IPB3',
  IPB4: 'IPB4',
  JOOMLA: 'JOOMLA',
  MD5VB: 'MD5VB',
  MYBB: 'MYBB',
  PBKDF2: 'PBKDF2',
  PBKDF2DJANGO: 'PBKDF2DJANGO',
  PHPBB: 'PHPBB',
  PHPFUSION: 'PHPFUSION',
  ROYALAUTH: 'ROYALAUTH',
  SALTED2MD5: 'SALTED2MD5',
  SALTEDSHA512: 'SALTEDSHA512',
  SHA256: 'SHA256',
  SMF: 'SMF',
  TWO_FACTOR: 'TWO_FACTOR',
  WBB3: 'WBB3',
  WBB4: 'WBB4',
  WORDPRESS: 'WORDPRESS',
  XAUTH: 'XAUTH',
  XFBCRYPT: 'XFBCRYPT',
  XENFORO: 'XFBCRYPT',

  // Deprecated algorithms from AuthMeReloaded
  DOUBLEMD5: 'DOUBLEMD5',
  MD5: 'MD5',
  PLAINTEXT: 'PLAINTEXT',
  SHA1: 'SHA1',
  SHA512: 'SHA512',
  WHIRLPOOL: 'WHIRLPOOL'
});

const ALIASES = Object.freeze({
  XENFORO: 'XFBCRYPT',
  TWOFACTOR: 'TWO_FACTOR',
  '2FA': 'TWO_FACTOR',
  TOTP: 'TWO_FACTOR'
});

/**
 * Resolves a Type enum value or string name (case-insensitive) to canonical HashAlgorithm key.
 * @param {string} type
 * @returns {string}
 */
function resolveType(type) {
  if (typeof type !== 'string' || !type.trim()) {
    throw new TypeError('Algorithm type must be a non-empty string (e.g. Type.SHA256)');
  }
  const upper = type.trim().toUpperCase();
  const canonical = ALIASES[upper] || upper;
  if (!Object.prototype.hasOwnProperty.call(Type, canonical) || canonical === 'XENFORO') {
    throw new Error(`Unsupported AuthMe encryption type: "${type}"`);
  }
  return canonical;
}

module.exports = {
  Type,
  HashAlgorithm: Type,
  resolveType
};
