export type HashAlgorithmType =
  | 'ARGON2'
  | 'BCRYPT'
  | 'BCRYPT2Y'
  | 'CMW'
  | 'CRAZYCRYPT1'
  | 'IPB3'
  | 'IPB4'
  | 'JOOMLA'
  | 'MD5VB'
  | 'MYBB'
  | 'PBKDF2'
  | 'PBKDF2DJANGO'
  | 'PHPBB'
  | 'PHPFUSION'
  | 'ROYALAUTH'
  | 'SALTED2MD5'
  | 'SALTEDSHA512'
  | 'SHA256'
  | 'SMF'
  | 'TWO_FACTOR'
  | 'WBB3'
  | 'WBB4'
  | 'WORDPRESS'
  | 'XAUTH'
  | 'XFBCRYPT'
  | 'XENFORO'
  | 'DOUBLEMD5'
  | 'MD5'
  | 'PLAINTEXT'
  | 'SHA1'
  | 'SHA512'
  | 'WHIRLPOOL';

export type SeparateSaltType =
  | 'IPB3'
  | 'IPB4'
  | 'MYBB'
  | 'PHPFUSION'
  | 'SALTED2MD5'
  | 'SALTEDSHA512'
  | 'SMF'
  | 'WBB3';

export type SingleHashType = Exclude<HashAlgorithmType, SeparateSaltType>;

export const Type: {
  readonly ARGON2: 'ARGON2';
  readonly BCRYPT: 'BCRYPT';
  readonly BCRYPT2Y: 'BCRYPT2Y';
  readonly CMW: 'CMW';
  readonly CRAZYCRYPT1: 'CRAZYCRYPT1';
  readonly IPB3: 'IPB3';
  readonly IPB4: 'IPB4';
  readonly JOOMLA: 'JOOMLA';
  readonly MD5VB: 'MD5VB';
  readonly MYBB: 'MYBB';
  readonly PBKDF2: 'PBKDF2';
  readonly PBKDF2DJANGO: 'PBKDF2DJANGO';
  readonly PHPBB: 'PHPBB';
  readonly PHPFUSION: 'PHPFUSION';
  readonly ROYALAUTH: 'ROYALAUTH';
  readonly SALTED2MD5: 'SALTED2MD5';
  readonly SALTEDSHA512: 'SALTEDSHA512';
  readonly SHA256: 'SHA256';
  readonly SMF: 'SMF';
  readonly TWO_FACTOR: 'TWO_FACTOR';
  readonly WBB3: 'WBB3';
  readonly WBB4: 'WBB4';
  readonly WORDPRESS: 'WORDPRESS';
  readonly XAUTH: 'XAUTH';
  readonly XFBCRYPT: 'XFBCRYPT';
  readonly XENFORO: 'XFBCRYPT';
  readonly DOUBLEMD5: 'DOUBLEMD5';
  readonly MD5: 'MD5';
  readonly PLAINTEXT: 'PLAINTEXT';
  readonly SHA1: 'SHA1';
  readonly SHA512: 'SHA512';
  readonly WHIRLPOOL: 'WHIRLPOOL';
};

export const HashAlgorithm: typeof Type;

export interface HashedPassword {
  hash: string;
  salt: string | null;
}

export interface EncryptOptions {
  salt?: string | Buffer;
  username?: string;
  name?: string;
  rounds?: number;
  cost?: number;
  iterations?: number;
  memory?: number;
  parallelism?: number;
  hashLength?: number;
  saltLength?: number;
  raw?: boolean;
  lowercaseUsername?: boolean;
}

export interface VerifyOptions {
  salt?: string;
  username?: string;
  name?: string;
  lowercaseUsername?: boolean;
  timestampMs?: number;
  window?: number;
}

export type HashRecordInput =
  | string
  | {
      hash?: string;
      password?: string;
      salt?: string | null;
      username?: string;
      name?: string;
    };

export interface AlgorithmInfo {
  type: HashAlgorithmType;
  recommendation: 'RECOMMENDED' | 'ACCEPTABLE' | 'DO_NOT_USE' | 'DOES_NOT_WORK' | 'DEPRECATED';
  deprecated: boolean;
  saltType: 'TEXT' | 'USERNAME' | 'NONE';
  saltLength: number | null;
  hasSeparateSalt: boolean;
  asciiRestricted: boolean;
  requiresUsername: boolean;
}

export function computeHash(
  type: HashAlgorithmType | (string & {}),
  password?: string,
  extra?: string | number | Buffer | EncryptOptions
): HashedPassword;

export function encrypt(
  type: SeparateSaltType,
  password: string,
  extra?: string | number | Buffer | EncryptOptions
): HashedPassword;
export function encrypt(
  type: SingleHashType,
  password: string,
  extra: EncryptOptions & { raw: true }
): HashedPassword;
export function encrypt(
  type: SingleHashType,
  password?: string,
  extra?: string | number | Buffer | (EncryptOptions & { raw?: false })
): string;
export function encrypt(
  type: HashAlgorithmType | (string & {}),
  password?: string,
  extra?: string | number | Buffer | EncryptOptions
): string | HashedPassword;

export function verify(
  type: HashAlgorithmType | (string & {}),
  password: string,
  hashOrRecord: HashRecordInput,
  extra?: string | VerifyOptions
): boolean;

export const compare: typeof verify;
export const comparePassword: typeof verify;
export const decrypt: typeof verify;
export const decrpyt: typeof verify;

export function generateSalt(
  type: HashAlgorithmType | (string & {}),
  options?: { saltLength?: number }
): string | null;

export function hasSeparateSalt(type: HashAlgorithmType | (string & {})): boolean;
export function getAlgorithmInfo(type: HashAlgorithmType | (string & {})): AlgorithmInfo;
export function listAlgorithms(): HashAlgorithmType[];

export const helpers: {
  readonly twoFactor: {
    getQrBarcodeUrl(user: string, host: string, secret: string): string;
    generateTotpCode(secretKey: string, timeStep: number): number;
  };
  readonly xfBcrypt: {
    getHashFromBlob(blob: string | Buffer): string;
    serializeHash(hash: string): string;
  };
  readonly whirlpool: (input: string | Buffer) => string;
};

export class AuthMe {
  defaultOptions: EncryptOptions;
  constructor(defaultOptions?: EncryptOptions);

  encrypt: typeof encrypt;
  computeHash: typeof computeHash;
  verify: typeof verify;
  compare: typeof compare;
  comparePassword: typeof comparePassword;
  decrypt: typeof decrypt;
  decrpyt: typeof decrpyt;
  generateSalt: typeof generateSalt;
  hasSeparateSalt: typeof hasSeparateSalt;
  getAlgorithmInfo: typeof getAlgorithmInfo;
  listAlgorithms: typeof listAlgorithms;

  static Type: typeof Type;
  static HashAlgorithm: typeof HashAlgorithm;
  static encrypt: typeof encrypt;
  static computeHash: typeof computeHash;
  static verify: typeof verify;
  static compare: typeof compare;
  static comparePassword: typeof comparePassword;
  static decrypt: typeof decrypt;
  static decrpyt: typeof decrpyt;
  static generateSalt: typeof generateSalt;
  static hasSeparateSalt: typeof hasSeparateSalt;
  static getAlgorithmInfo: typeof getAlgorithmInfo;
  static listAlgorithms: typeof listAlgorithms;
  static helpers: typeof helpers;
}

declare const authme: {
  AuthMe: typeof AuthMe;
  Type: typeof Type;
  HashAlgorithm: typeof HashAlgorithm;
  encrypt: typeof encrypt;
  computeHash: typeof computeHash;
  verify: typeof verify;
  compare: typeof compare;
  comparePassword: typeof comparePassword;
  decrypt: typeof decrypt;
  decrpyt: typeof decrpyt;
  generateSalt: typeof generateSalt;
  hasSeparateSalt: typeof hasSeparateSalt;
  getAlgorithmInfo: typeof getAlgorithmInfo;
  listAlgorithms: typeof listAlgorithms;
  helpers: typeof helpers;
};

export default authme;
