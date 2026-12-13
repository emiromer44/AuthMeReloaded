import test from 'node:test';
import assert from 'node:assert/strict';
import authme, { AuthMe, Type, encrypt, decrypt, decrpyt } from '../src/index.mjs';

test('ESM named and default exports work identically to CJS', () => {
  const hash = encrypt(Type.SHA256, 'esm_password');
  assert.equal(decrypt(Type.SHA256, 'esm_password', hash), true);
  assert.equal(decrpyt(Type.SHA256, 'esm_password', hash), true);
  assert.equal(authme.verify(Type.SHA256, 'wrong', hash), false);

  const staticHash = AuthMe.encrypt(Type.SHA256, 'esm_static');
  assert.equal(AuthMe.decrypt(Type.SHA256, 'esm_static', staticHash), true);
  assert.equal(new AuthMe().decrypt(Type.SHA256, 'esm_static', staticHash), true);
});
