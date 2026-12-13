'use strict';

const crypto = require('crypto');

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const SECRET_BYTES = 10;
const TIME_PRECISION = 3;
const STEP_MS = 30_000;

function base32Encode(buf) {
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < buf.length; i++) {
    value = (value << 8) | buf[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 0x1f];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 0x1f];
  }
  while (output.length % 8 !== 0) {
    output += '=';
  }
  return output;
}

function base32Decode(str) {
  const cleaned = String(str).toUpperCase().replace(/=+$/, '');
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (let i = 0; i < cleaned.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(cleaned[i]);
    if (idx === -1) {
      throw new Error(`Invalid Base32 character: '${cleaned[i]}'`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

function generateTotpCode(secretKey, timeStep) {
  const key = base32Decode(secretKey);
  const data = Buffer.allocUnsafe(8);
  data.writeBigUInt64BE(BigInt(timeStep));

  const hash = crypto.createHmac('sha1', key).update(data).digest();
  const offset = hash[hash.length - 1] & 0x0f;

  const truncated =
    ((hash[offset] & 0x7f) << 24) |
    ((hash[offset + 1] & 0xff) << 16) |
    ((hash[offset + 2] & 0xff) << 8) |
    (hash[offset + 3] & 0xff);

  return truncated % 1_000_000;
}

function generateSecret() {
  return base32Encode(crypto.randomBytes(SECRET_BYTES));
}

function verifyCode(secretKey, userInput, timestampMs = Date.now(), window = TIME_PRECISION) {
  if (typeof userInput !== 'string' && typeof userInput !== 'number') {
    return false;
  }
  const str = String(userInput).trim();
  if (!/^\d{1,6}$/.test(str)) {
    return false;
  }
  const code = Number.parseInt(str, 10);
  const currentStep = Math.floor(timestampMs / STEP_MS);
  try {
    for (let i = -window; i <= window; i++) {
      if (generateTotpCode(secretKey, currentStep + i) === code) {
        return true;
      }
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Matches TwoFactor.getQrBarcodeUrl(user, host, secret).
 */
function getQrBarcodeUrl(user, host, secret) {
  const escapedUser = encodeURIComponent(String(user));
  const escapedHost = encodeURIComponent(String(host));
  return (
    'https://www.google.com/chart?chs=130x130&chld=M%7C0&cht=qr' +
    `&chl=otpauth://totp/${escapedUser}@${escapedHost}%3Fsecret%3D${secret}`
  );
}

module.exports = {
  base32Encode,
  base32Decode,
  generateTotpCode,
  generateSecret,
  verifyCode,
  getQrBarcodeUrl
};
