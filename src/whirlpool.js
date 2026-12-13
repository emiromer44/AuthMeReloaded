'use strict';

/**
 * Pure JavaScript implementation of the Whirlpool 512-bit hash function (NESSIE / ISO 10118-3),
 * matching fr.xephi.authme.security.crypts.Whirlpool.
 */

const R = 10;
const DIGEST_BYTES = 64;

const SBOX =
  '\u1823\uc6E8\u87B8\u014F\u36A6\ud2F5\u796F\u9152' +
  '\u60Bc\u9B8E\uA30c\u7B35\u1dE0\ud7c2\u2E4B\uFE57' +
  '\u1577\u37E5\u9FF0\u4AdA\u58c9\u290A\uB1A0\u6B85' +
  '\uBd5d\u10F4\ucB3E\u0567\uE427\u418B\uA77d\u95d8' +
  '\uFBEE\u7c66\udd17\u479E\ucA2d\uBF07\uAd5A\u8333' +
  '\u6302\uAA71\uc819\u49d9\uF2E3\u5B88\u9A26\u32B0' +
  '\uE90F\ud580\uBEcd\u3448\uFF7A\u905F\u2068\u1AAE' +
  '\uB454\u9322\u64F1\u7312\u4008\uc3Ec\udBA1\u8d3d' +
  '\u9700\ucF2B\u7682\ud61B\uB5AF\u6A50\u45F3\u30EF' +
  '\u3F55\uA2EA\u65BA\u2Fc0\udE1c\uFd4d\u9275\u068A' +
  '\uB2E6\u0E1F\u62d4\uA896\uF9c5\u2559\u8472\u394c' +
  '\u5E78\u388c\ud1A5\uE261\uB321\u9c1E\u43c7\uFc04' +
  '\u5199\u6d0d\uFAdF\u7E24\u3BAB\ucE11\u8F4E\uB7EB' +
  '\u3c81\u94F7\uB913\u2cd3\uE76E\uc403\u5644\u7FA9' +
  '\u2ABB\uc153\udc0B\u9d6c\u3174\uF646\uAc89\u14E1' +
  '\u163A\u6909\u70B6\ud0Ed\ucc42\u98A4\u285c\uF886';

const MASK64 = 0xffffffffffffffffn;
const C = Array.from({ length: 8 }, () => new BigUint64Array(256));
const RC = new BigUint64Array(R + 1);

for (let x = 0; x < 256; x++) {
  const c = SBOX.charCodeAt(x >> 1);
  const v1 = BigInt((x & 1) === 0 ? c >>> 8 : c & 0xff);
  let v2 = v1 << 1n;
  if (v2 >= 0x100n) v2 ^= 0x11dn;
  let v4 = v2 << 1n;
  if (v4 >= 0x100n) v4 ^= 0x11dn;
  const v5 = v4 ^ v1;
  let v8 = v4 << 1n;
  if (v8 >= 0x100n) v8 ^= 0x11dn;
  const v9 = v8 ^ v1;

  C[0][x] =
    (v1 << 56n) |
    (v1 << 48n) |
    (v4 << 40n) |
    (v1 << 32n) |
    (v8 << 24n) |
    (v5 << 16n) |
    (v2 << 8n) |
    v9;

  for (let t = 1; t < 8; t++) {
    const prev = C[t - 1][x];
    C[t][x] = ((prev >> 8n) | (prev << 56n)) & MASK64;
  }
}

RC[0] = 0n;
for (let r = 1; r <= R; r++) {
  const i = 8 * (r - 1);
  RC[r] =
    (C[0][i] & 0xff00000000000000n) ^
    (C[1][i + 1] & 0x00ff000000000000n) ^
    (C[2][i + 2] & 0x0000ff0000000000n) ^
    (C[3][i + 3] & 0x000000ff00000000n) ^
    (C[4][i + 4] & 0x00000000ff000000n) ^
    (C[5][i + 5] & 0x0000000000ff0000n) ^
    (C[6][i + 6] & 0x000000000000ff00n) ^
    (C[7][i + 7] & 0x00000000000000ffn);
}

class WhirlpoolHasher {
  constructor() {
    this.bitLength = new Uint8Array(32);
    this.buffer = new Uint8Array(64);
    this.bufferBits = 0;
    this.bufferPos = 0;
    this.hash = new BigUint64Array(8);
    this.K = new BigUint64Array(8);
    this.L = new BigUint64Array(8);
    this.block = new BigUint64Array(8);
    this.state = new BigUint64Array(8);
  }

  init() {
    this.bitLength.fill(0);
    this.bufferBits = 0;
    this.bufferPos = 0;
    this.buffer[0] = 0;
    this.hash.fill(0n);
  }

  processBuffer() {
    const { buffer, block, state, K, L, hash } = this;
    for (let i = 0, j = 0; i < 8; i++, j += 8) {
      block[i] =
        (BigInt(buffer[j]) << 56n) |
        (BigInt(buffer[j + 1]) << 48n) |
        (BigInt(buffer[j + 2]) << 40n) |
        (BigInt(buffer[j + 3]) << 32n) |
        (BigInt(buffer[j + 4]) << 24n) |
        (BigInt(buffer[j + 5]) << 16n) |
        (BigInt(buffer[j + 6]) << 8n) |
        BigInt(buffer[j + 7]);
    }

    for (let i = 0; i < 8; i++) {
      K[i] = hash[i];
      state[i] = block[i] ^ K[i];
    }

    for (let r = 1; r <= R; r++) {
      for (let i = 0; i < 8; i++) {
        let l = 0n;
        for (let t = 0, s = 56n; t < 8; t++, s -= 8n) {
          l ^= C[t][Number((K[(i - t) & 7] >> s) & 0xffn)];
        }
        L[i] = l;
      }
      for (let i = 0; i < 8; i++) {
        K[i] = L[i];
      }
      K[0] ^= RC[r];

      for (let i = 0; i < 8; i++) {
        let l = K[i];
        for (let t = 0, s = 56n; t < 8; t++, s -= 8n) {
          l ^= C[t][Number((state[(i - t) & 7] >> s) & 0xffn)];
        }
        L[i] = l;
      }
      for (let i = 0; i < 8; i++) {
        state[i] = L[i];
      }
    }

    for (let i = 0; i < 8; i++) {
      hash[i] ^= state[i] ^ block[i];
    }
  }

  addBytes(source, sourceBits) {
    let sourcePos = 0;
    const sourceGap = (8 - (sourceBits & 7)) & 7;
    const bufferRem = this.bufferBits & 7;
    let b;

    let value = BigInt(sourceBits);
    for (let i = 31, carry = 0n; i >= 0; i--) {
      carry += BigInt(this.bitLength[i]) + (value & 0xffn);
      this.bitLength[i] = Number(carry & 0xffn);
      carry >>= 8n;
      value >>= 8n;
    }

    while (sourceBits > 8) {
      b =
        ((source[sourcePos] << sourceGap) & 0xff) |
        ((source[sourcePos + 1] & 0xff) >>> (8 - sourceGap));

      this.buffer[this.bufferPos++] |= b >>> bufferRem;
      this.bufferBits += 8 - bufferRem;
      if (this.bufferBits === 512) {
        this.processBuffer();
        this.bufferBits = 0;
        this.bufferPos = 0;
      }
      this.buffer[this.bufferPos] = (b << (8 - bufferRem)) & 0xff;
      this.bufferBits += bufferRem;

      sourceBits -= 8;
      sourcePos++;
    }

    if (sourceBits > 0) {
      b = (source[sourcePos] << sourceGap) & 0xff;
      this.buffer[this.bufferPos] |= b >>> bufferRem;
    } else {
      b = 0;
    }

    if (bufferRem + sourceBits < 8) {
      this.bufferBits += sourceBits;
    } else {
      this.bufferPos++;
      this.bufferBits += 8 - bufferRem;
      sourceBits -= 8 - bufferRem;
      if (this.bufferBits === 512) {
        this.processBuffer();
        this.bufferBits = 0;
        this.bufferPos = 0;
      }
      this.buffer[this.bufferPos] = (b << (8 - bufferRem)) & 0xff;
      this.bufferBits += sourceBits;
    }
  }

  /**
   * Matches Whirlpool.NESSIEadd(String): casts each UTF-16 code unit to low 8 bits.
   * @param {string} source
   */
  addString(source) {
    if (source.length > 0) {
      const data = new Uint8Array(source.length);
      for (let i = 0; i < source.length; i++) {
        data[i] = source.charCodeAt(i) & 0xff;
      }
      this.addBytes(data, 8 * data.length);
    }
  }

  finalize() {
    this.buffer[this.bufferPos] |= 0x80 >>> (this.bufferBits & 7);
    this.bufferPos++;
    if (this.bufferPos > 32) {
      while (this.bufferPos < 64) {
        this.buffer[this.bufferPos++] = 0;
      }
      this.processBuffer();
      this.bufferPos = 0;
    }
    while (this.bufferPos < 32) {
      this.buffer[this.bufferPos++] = 0;
    }
    this.buffer.set(this.bitLength, 32);
    this.processBuffer();

    const digest = Buffer.allocUnsafe(DIGEST_BYTES);
    for (let i = 0, j = 0; i < 8; i++, j += 8) {
      const h = this.hash[i];
      digest[j] = Number((h >> 56n) & 0xffn);
      digest[j + 1] = Number((h >> 48n) & 0xffn);
      digest[j + 2] = Number((h >> 40n) & 0xffn);
      digest[j + 3] = Number((h >> 32n) & 0xffn);
      digest[j + 4] = Number((h >> 24n) & 0xffn);
      digest[j + 5] = Number((h >> 16n) & 0xffn);
      digest[j + 6] = Number((h >> 8n) & 0xffn);
      digest[j + 7] = Number(h & 0xffn);
    }
    return digest;
  }
}

/**
 * Computes Whirlpool hash returning uppercase 128-char hex string (matching AuthMe Whirlpool.computeHash).
 * @param {string|Buffer} input
 * @returns {string}
 */
function whirlpool(input) {
  const w = new WhirlpoolHasher();
  w.init();
  if (Buffer.isBuffer(input)) {
    w.addBytes(input, 8 * input.length);
  } else {
    w.addString(String(input));
  }
  return w.finalize().toString('hex').toUpperCase();
}

module.exports = {
  WhirlpoolHasher,
  whirlpool
};
