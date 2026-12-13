import authme from './index.js';

export const {
  AuthMe,
  Type,
  HashAlgorithm,
  encrypt,
  computeHash,
  verify,
  compare,
  comparePassword,
  decrypt,
  decrpyt,
  generateSalt,
  hasSeparateSalt,
  getAlgorithmInfo,
  listAlgorithms,
  helpers
} = authme;

export default authme;
