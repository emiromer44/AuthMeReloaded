'use strict';

const crypto = require('crypto');
const { isEqual, toJavaLatin1Bytes } = require('./utils');

const ITOA64 = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

function encode64(src, count) {
  let buf = src;
  if (buf.length < count) {
    buf = Buffer.alloc(count);
    src.copy(buf);
  }
  let output = '';
  let i = 0;
  do {
    let value = buf[i++];
    output += ITOA64[value & 0x3f];
    if (i < count) {
      value |= buf[i] << 8;
    }
    output += ITOA64[(value >> 6) & 0x3f];
    if (i++ >= count) break;
    if (i < count) {
      value |= buf[i] << 16;
    }
    output += ITOA64[(value >> 12) & 0x3f];
    if (i++ >= count) break;
    output += ITOA64[(value >> 18) & 0x3f];
  } while (i < count);
  return output;
}

/**
 * WordPress / phpass portable password hashing ($P$ or $H$).
 * Matches fr.xephi.authme.security.crypts.Wordpress.
 */
function wordpressCrypt(password, setting) {
  let output = '*0';
  if (setting.slice(0, 2).toLowerCase() === output) {
    output = '*1';
  }
  const id = setting.slice(0, 3);
  if (id !== '$P$' && id !== '$H$') {
    return output;
  }
  const countLog2 = ITOA64.indexOf(setting[3]);
  if (countLog2 < 7 || countLog2 > 30) {
    return output;
  }
  let count = 1 << countLog2;
  const salt = setting.slice(4, 12);
  if (salt.length !== 8) {
    return output;
  }

  const passBytes = Buffer.from(password, 'utf8');
  let hash = crypto
    .createHash('md5')
    .update(Buffer.concat([Buffer.from(salt, 'utf8'), passBytes]))
    .digest();

  do {
    hash = crypto
      .createHash('md5')
      .update(Buffer.concat([hash, passBytes]))
      .digest();
  } while (--count > 0);

  return setting.slice(0, 12) + encode64(hash, 16);
}

function wordpressGenerateSetting() {
  const random = crypto.randomBytes(6);
  const iterationCountLog2 = 8;
  return '$P$' + ITOA64[Math.min(iterationCountLog2 + 5, 30)] + encode64(random, 6);
}

function wordpressHash(password) {
  return wordpressCrypt(password, wordpressGenerateSetting());
}

function wordpressVerify(password, hash) {
  if (typeof hash !== 'string' || hash.length < 12) {
    return false;
  }
  return isEqual(hash, wordpressCrypt(password, hash));
}

/**
 * phpBB legacy $H$ salted MD5 (uses ISO-8859-1 bytes like PhpBB.PhpassSaltedMd5).
 */
function phpbbCryptPrivate(password, setting) {
  if (typeof setting !== 'string' || setting.slice(0, 3) !== '$H$') {
    return '*';
  }
  const countLog2 = ITOA64.indexOf(setting[3]);
  if (countLog2 < 7 || countLog2 > 30) {
    return '*';
  }
  let count = 1 << countLog2;
  const salt = setting.slice(4, 12);
  if (salt.length !== 8) {
    return '*';
  }

  const passBytes = toJavaLatin1Bytes(password);
  const saltBytes = toJavaLatin1Bytes(salt);
  let hash = crypto
    .createHash('md5')
    .update(Buffer.concat([saltBytes, passBytes]))
    .digest();

  do {
    hash = crypto
      .createHash('md5')
      .update(Buffer.concat([hash, passBytes]))
      .digest();
  } while (--count > 0);

  return setting.slice(0, 12) + encode64(hash, 16);
}

function phpbbVerifySaltedMd5(password, hash) {
  return isEqual(hash, phpbbCryptPrivate(password, hash));
}

function phpbbPlainMd5(password) {
  return crypto.createHash('md5').update(toJavaLatin1Bytes(password)).digest('hex');
}

module.exports = {
  wordpressHash,
  wordpressVerify,
  phpbbVerifySaltedMd5,
  phpbbPlainMd5
};
