# authmereloaded

Node.js implementation of **all 31 password hashing & verification methods** from the Minecraft plugin **AuthMeReloaded** (`5.6.0`), producing and verifying the exact same `password` and `salt` values stored in AuthMeReloaded's database (MySQL, SQLite, etc.).

- Pure JavaScript (zero native `node-gyp` dependencies)
- CommonJS (`require`) & ES Modules (`import`) + full TypeScript `.d.ts` definitions
- Verified against every official AuthMeReloaded Java unit test vector

## Installation

```bash
npm install authmereloaded
```

## Quick Start

```js
const { AuthMe, Type } = require('authmereloaded');

// 1. Default AuthMe algorithm (SHA256)
const dbHash = AuthMe.encrypt(Type.SHA256, 'myPassword123');
// -> "$SHA$a1b2c3d4e5f67890$..." (exact `password` column value in AuthMe DB)

const isValid = AuthMe.decrypt(Type.SHA256, 'myPassword123', dbHash);
// -> true (also available as AuthMe.verify / AuthMe.compare / AuthMe.decrpyt)

// Optional instance usage:
const authme = new AuthMe();
const hash2 = authme.encrypt(Type.SHA256, 'myPassword123');
authme.decrypt(Type.SHA256, 'myPassword123', hash2); // -> true
```

> **Note on `decrypt` / `verify`:** Password hashes are one-way cryptographic functions, so `AuthMe.decrypt(...)` (and `AuthMe.verify(...)` / `AuthMe.compare(...)` / `AuthMe.decrpyt(...)`) checks whether a plaintext password matches the stored AuthMe database hash and returns `true` or `false`.

### ESM & TypeScript

```ts
import { AuthMe, Type } from 'authmereloaded';

const hash = AuthMe.encrypt(Type.BCRYPT, 'myPassword123');
const ok = AuthMe.verify(Type.BCRYPT, 'myPassword123', hash);
```

## Database-Exact Usage Examples

### Single-column algorithms (`password` column only, `salt` column is `NULL`)

Algorithms like `SHA256`, `BCRYPT`, `BCRYPT2Y`, `ARGON2`, `PBKDF2`, `PBKDF2DJANGO`, `WORDPRESS`, `WBB4`, `XAUTH`, `JOOMLA`, `MD5VB`, `PHPBB`, `XFBCRYPT` (`XENFORO`), `ROYALAUTH`, `CMW`, `MD5`, `DOUBLEMD5`, `SHA1`, `SHA512`, `WHIRLPOOL`:

```js
// Encrypt (returns exact `password` column string)
const hash = authme.encrypt(Type.SHA256, 'secret');
// Custom salt (optional):
const hashWithSalt = authme.encrypt(Type.SHA256, 'secret', '11aa0706173d7272');

// BCrypt with custom rounds (AuthMe default is 12)
const bcHash = authme.encrypt(Type.BCRYPT, 'secret', { rounds: 10 });

// PBKDF2 with custom rounds (AuthMe default is 10000)
const pbHash = authme.encrypt(Type.PBKDF2, 'secret', { rounds: 10000 });

// Verify
const valid = authme.decrypt(Type.SHA256, 'secret', hash); // true
```

### Separate-salt algorithms (`password` AND `salt` columns in DB)

Algorithms like `MYBB`, `IPB3`, `IPB4`, `PHPFUSION`, `SALTED2MD5`, `SALTEDSHA512`, `WBB3`:

```js
// Encrypt returns { hash, salt } matching AuthMe's `password` and `salt` columns
const { hash, salt } = authme.encrypt(Type.MYBB, 'secret');

// Verify using (type, password, hash, salt):
authme.decrypt(Type.MYBB, 'secret', hash, salt); // true

// Or pass the DB row directly ({ hash, salt } or { password, salt }):
authme.decrypt(Type.MYBB, 'secret', { password: hash, salt }); // true
```

### Username-salted algorithms (`CRAZYCRYPT1`, `SMF`)

```js
// AuthMe lowercases the username before hashing in the database
const ccHash = authme.encrypt(Type.CRAZYCRYPT1, 'secret', 'Steve');
authme.decrypt(Type.CRAZYCRYPT1, 'secret', ccHash, 'Steve'); // true

// SMF also generates a 4-char separate cookie salt in the `salt` column
const smf = authme.encrypt(Type.SMF, 'secret', 'Steve');
// -> { hash: '...', salt: 'a1b2' }
authme.decrypt(Type.SMF, 'secret', smf, 'Steve'); // true
```

### Two-Factor TOTP (`TWO_FACTOR`)

```js
const secret = authme.encrypt(Type.TWO_FACTOR); // 16-char Base32 TOTP secret
const qrUrl = authme.helpers.twoFactor.getQrBarcodeUrl('Steve', 'play.example.com', secret);
const ok = authme.verify(Type.TWO_FACTOR, '123456', secret);
```

### Always getting `{ hash, salt }` (`computeHash`)

If you want a consistent `{ hash, salt }` object for all algorithms (just like AuthMe's Java `HashedPassword`):

```js
const record = authme.computeHash(Type.SHA256, 'secret');
// -> { hash: '$SHA$...', salt: null }
```

## Supported Algorithms (`Type`)

| `Type` | Separate `salt` column? | Notes |
| --- | --- | --- |
| `ARGON2` | No | Argon2i (`m=65536, t=2, p=1`) |
| `BCRYPT` | No | `$2a$`, default 12 rounds |
| `BCRYPT2Y` | No | `$2y$`, default 10 rounds |
| `CMW` | No | `md5(sha1(password))` |
| `CRAZYCRYPT1` | No | Requires `username` |
| `IPB3` | Yes (5 hex) | `md5(md5(salt) + md5(password))` |
| `IPB4` | Yes (22 chars) | `$2a$13$` + extracted salt |
| `JOOMLA` | No | `md5(password + salt):salt` |
| `MD5VB` | No | `$MD5vb$salt$hash` |
| `MYBB` | Yes (8 chars) | `md5(md5(salt) + md5(password))` |
| `PBKDF2` | No | `pbkdf2_sha256$10000$salt$HEX` |
| `PBKDF2DJANGO` | No | `pbkdf2_sha256$24000$salt$base64` (ASCII) |
| `PHPBB` | No | `$2y$10$` (verifies `$2*`, `$H$`, and MD5) |
| `PHPFUSION` | Yes (12 hex) | HMAC-SHA256 (ASCII) |
| `ROYALAUTH` | No | 25x SHA-512 |
| `SALTED2MD5` | Yes (default 8 hex) | `md5(md5(password) + salt)` |
| `SALTEDSHA512` | Yes (32 hex) | `sha512(password + salt)` |
| `SHA256` | No | `$SHA$salt$sha256(sha256(password) + salt)` |
| `SMF` | Yes (4 chars) | Requires `username` |
| `TWO_FACTOR` | No | Base32 TOTP secret & 6-digit verifier |
| `WBB3` | Yes (40 hex) | Nested salted SHA-1 |
| `WBB4` | No | Double `$2a$08$` BCrypt |
| `WORDPRESS` | No | Portable phpass `$P$` |
| `XAUTH` | No | Salted Whirlpool |
| `XFBCRYPT` (`XENFORO`) | No | `$2a$10$` + `helpers.xfBcrypt` blob utils |
| `DOUBLEMD5` | No | Deprecated in AuthMe |
| `MD5` | No | Deprecated in AuthMe |
| `PLAINTEXT` | No | Deprecated in AuthMe |
| `SHA1` | No | Deprecated in AuthMe |
| `SHA512` | No | Deprecated in AuthMe |
| `WHIRLPOOL` | No | Deprecated in AuthMe (uppercase hex) |

## API Reference

- `authme.encrypt(type, password, extra?)`
- `authme.decrypt(type, password, hashOrRecord, extra?)` (aliases: `verify`, `compare`, `comparePassword`, `decrpyt`)
- `authme.computeHash(type, password, extra?)` -> `{ hash, salt }`
- `authme.generateSalt(type, options?)`
- `authme.hasSeparateSalt(type)`
- `authme.getAlgorithmInfo(type)`
- `authme.listAlgorithms()`
- `authme.helpers.twoFactor` / `authme.helpers.xfBcrypt` / `authme.helpers.whirlpool`

## License

Licensed under [CC-BY-NC-SA-4.0](LICENSE) (Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International):
- Anyone may use, copy, and adapt this software.
- Commercial use or commercial sale is prohibited.
- Any modifications or derivative works must be shared under the same license (`CC-BY-NC-SA-4.0`).
