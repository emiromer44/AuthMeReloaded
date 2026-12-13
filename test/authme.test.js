'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const authme = require('../src/index.js');
const { Type } = authme;

const GIVEN_PASSWORDS = ['password', 'PassWord1', '&^%te$t?Pw@_', 'âË_3(íù*'];
const INTERNAL_PASSWORDS = ['test1234', 'Ab_C73', '(!#&$~`_-Aa0', 'Ûïé1&?+A'];
const BOGUS_HASHES = [
  '',
  'test',
  '$t$test$',
  '$SHA$Test$$$$',
  '$$$$$',
  'asdfg:hjkl',
  '::test',
  '~#$#~~~#$#~',
  'd41d8cd98f00b204e9800998ecf8427e',
  '$2y$7a$da641e404b982ed'
];

// Official vectors extracted from AuthMeReloaded-5.6.0/src/test/java/fr/xephi/authme/security/crypts/*Test.java
const OFFICIAL_VECTORS = [
  {
    name: 'ARGON2',
    type: Type.ARGON2,
    vectors: [
      '$argon2i$v=19$m=65536,t=2,p=1$dOP8NiXsPTcMgzI4Z8Rbew$ShdowtoTEWTL5UTFz1UgQOigb9JOlm4ZxWPA6WbIeUw',
      '$argon2i$v=19$m=65536,t=2,p=1$amZHbPfgc5peKd/4w1AI1g$Q2PUiOVw47TACijP57U0xf7QfiZ00HV4eFzMDA6yKRE',
      '$argon2i$v=19$m=65536,t=2,p=1$58v7dWNn9/bpD00QLzSebw$7cMC7p0qceE3Mgf2yQp4X7c+UkO9oyJwQ7S6XTBubNs',
      '$argon2i$v=19$m=65536,t=2,p=1$93OSU71DgBOzpmhti7+6rQ$sSSI6QQQdoG9DlGwLjYz576kTek89nwr9CyNpy6bsL0'
    ]
  },
  {
    name: 'BCRYPT',
    type: Type.BCRYPT,
    vectors: [
      '$2a$10$6iATmYgwJVc3YONhVcZFve3Cfb5GnwvKhJ20r.hMjmcNkIT9.Uh9K',
      '$2a$10$LOhUxhEcS0vgDPv/jkXvCurNb7LjP9xUlEolJGk.Uhgikqc6FtIOi',
      '$2a$10$j9da7SGiaakWhzIms9BtwemLUeIhSEphGUQ3XSlvYgpYsGnGCKRBa',
      '$2a$10$mkmO3SNzQT/SA5fG/8P8PePz/DI/kKpIH8vd1Owf/fQfFu6F0QyWO'
    ]
  },
  {
    name: 'BCRYPT2Y',
    type: Type.BCRYPT2Y,
    vectors: [
      '$2y$10$da641e404b982edf1c7c0uTU9BcKzfA2vWKV05q6r.dCvm/93wqVK',
      '$2y$10$e52c48a76f5b86f5da899uiK/HYocyPsfQXESNbP278rIz08LKEP2',
      '$2y$10$be6f11548dc5fb4088410ONdC0dXnJ04y1RHcJh5fVF3XK5d.qgqK',
      '$2y$10$a8097db1fa4423b93f1b2eF6rMAGFkSX178fpROf/OvCFtrDebp6K'
    ]
  },
  {
    name: 'CMW',
    type: Type.CMW,
    vectors: [
      '1619d7adc23f4f633f11014d2f22b7d8',
      'c651798d2d9da38f86654107ae60c86a',
      '1fff869a744700cdb623a403c46e93ea',
      '6436230e0effff37af79302147319dda'
    ]
  },
  {
    name: 'CRAZYCRYPT1',
    type: Type.CRAZYCRYPT1,
    extra: { username: 'Test_Player00', lowercaseUsername: false },
    vectors: [
      'd5c76eb36417d4e97ec62609619e40a9e549a2598d0dab5a7194fd997a9305af78de2b93f958e150d19dd1e7f821043379ddf5f9c7f352bf27df91ae4913f3e8',
      '49c63f827c88196871e344e589bd46cc4fa6db3c27801bbad5374c0d216381977627c1d76f2114667d5dd117e046f7493eb06e4f461f4f848aa08f6f40a3e934',
      '6fefb0233bab6e6efb9c16f82cb0d8f569488905e2dae0e7c9dde700e7363da67213d37c44bc15f4a05854c9c21e5688389d416413c7309398aa96cb1f341d08',
      '46f51cde7657fdec9848bad0fd8e7fb97783cf5335f94dbb5260899ab0b04022a52d651b1c45345328850178e7165308c8c213040b0864de66018a0b769d37cb'
    ]
  },
  {
    name: 'DOUBLEMD5',
    type: Type.DOUBLEMD5,
    vectors: [
      '696d29e0940a4957748fe3fc9efd22a3',
      'c77aa2024d9fb7233a2872452d601aba',
      'fbd5790af706ec19f8a7ef161878758b',
      'cf3b0b6c6c7a4da95019634fb732aaf0'
    ]
  },
  {
    name: 'IPB3',
    type: Type.IPB3,
    vectors: [
      { hash: 'f8ecea1ce42b5babef369ff7692dbe3f', salt: '1715b' },
      { hash: '40a93731a931352e0619cdf09b975040', salt: 'ba91c' },
      { hash: 'a77ca982373946d5800430bd2947ba11', salt: 'a7725' },
      { hash: '383d7b9e2b707d6e894ec7b30e3032c3', salt: 'fa9fd' }
    ]
  },
  {
    name: 'IPB4',
    type: Type.IPB4,
    vectors: [
      { hash: '$2a$13$leEvXu77OIwPwNvtZIJvaeAx8EItGHuR3nIlq8416g0gXeJaQdrr2', salt: 'leEvXu77OIwPwNvtZIJval' },
      { hash: '$2a$13$xyTTP9zhQQtRRKIJPv5AuuOGJ6Ni9FLbDhcuIAcPjt3XzCxIWe3Uu', salt: 'xyTTP9zhQQtRRKIJPv5Au3' },
      { hash: '$2a$13$rGBrqErm9DZyzbxIGHlgf.xfA15/4d5Ay/TK.3y9lG3AljcoG9Lsi', salt: 'rGBrqErm9DZyzbxIGHlgfN' },
      { hash: '$2a$13$18dKXZLoGpeHHL81edM9HuipiUcMjn5VDJHlxwRUMRXfJ1b.ZQrJ.', salt: '18dKXZLoGpeHHL81edM9H6' }
    ]
  },
  {
    name: 'JOOMLA',
    type: Type.JOOMLA,
    vectors: [
      'b18c99813cd96df3a706652f47177490:377c4aaf92c5ed57711306909e6065ca',
      'c5af71da91a8841d95937ba24a5b7fdb:07068e5850930b794526a614438cafc7',
      'f5fccd5166af7080833d7c7a6a531295:7cb6eeabcfac67ffe1341ec43375a9e6',
      'dce946c6864d2223caeed9d80f356bcc:0c55fa3eca8c42557a989700ac1c4b8e'
    ]
  },
  {
    name: 'MD5',
    type: Type.MD5,
    vectors: [
      '5f4dcc3b5aa765d61d8327deb882cf99',
      'f2126d405f46ed603ff5b2950f062c96',
      '0833dcd2bc741f90c46bbac5498fd08f',
      'd1accd961cb7b688c87278191c1dfed3'
    ]
  },
  {
    name: 'MD5VB',
    type: Type.MD5VB,
    vectors: [
      '$MD5vb$bd9832fffa287321$5006d371fcb813f2347987f902a024ad',
      '$MD5vb$5e492c1166b5a828$c954fa5ee561700a097826971653b57f',
      '$MD5vb$3ec43cd46a61d70b$59687c0976f2e327b1245c8063f7008c',
      '$MD5vb$2fb6bf22929e3127$a7155b88e2899561fe16b14ccdb0d935'
    ]
  },
  {
    name: 'MYBB',
    type: Type.MYBB,
    vectors: [
      { hash: '57c7a16d860833db5030738f5a465d2b', salt: 'acdc14e6' },
      { hash: '08fbdf721f2c42d9780b7d66df0ba830', salt: '792fd7fb' },
      { hash: 'd602f38fb59ad9e185d5604f5d4ddb36', salt: '4b5534a4' },
      { hash: 'b3c39410d0ab8ae2a65c257820797fad', salt: 'e5a6cb14' }
    ]
  },
  {
    name: 'PBKDF2',
    type: Type.PBKDF2,
    vectors: [
      'pbkdf2_sha256$10000$b25801311edf$093E38B16DFF13FCE5CD64D5D888EE6E0376A3E572FE5DA6749515EA0F384413223A21C464B0BE899E64084D1FFEFD44F2AC768453C87F41B42CC6954C416900',
      'pbkdf2_sha256$10000$fe705da06c57$A41527BD58FED9C9E6F452FC1BA8B0C4C4224ECC63E37F71EB1A0865D2AB81BBFEBCA9B7B6A6E8AEF4717B43F8EB6FB4EDEFFBB399D9D991EF7E23013595BAF0',
      'pbkdf2_sha256$10000$05603593cdda$1D30D1D90D826C866755969F06C312E21CC3E8DA0B777E2C764700E4E1FD890B731FAF44753D68F3FC025D3EAA709E800FBF2AF61DB23464311FCE7D35353A30',
      'pbkdf2_sha256$10000$fb944d66d754$F7E3BF8CB07CE3B3C8C5C534F803252F7B4FD58832E33BA62BA46CA06F23BAE12BE03A9CB5874BCFD4469E42972406F920E59F002247B23C22A8CF3D0E7BFFE0'
    ]
  },
  {
    name: 'PBKDF2DJANGO',
    type: Type.PBKDF2DJANGO,
    vectors: [
      'pbkdf2_sha256$15000$50a7ff2d7e00$t7Qx2CfzMhGEbyCa3Wk5nJvNjj3N+FdxhpwJDerl4Fs=',
      'pbkdf2_sha256$15000$f9d8a58f3fe2$oMqmMGuJetdubW0cpubmT8CltQLjHT+L2GuwKsaWLx8=',
      'pbkdf2_sha256$15000$1170bc7a31f5$Ex/2aQsXm4kogLIYARpUPn04ccK5LYYjyVPpl32ALjE=',
      'pbkdf2_sha256$15000$c029bd67eea4$Hfw992SL2WtYQ6g2WLdxA09hbmMDwjrr/Z+uUggbxwo='
    ]
  },
  {
    name: 'PHPBB',
    type: Type.PHPBB,
    vectors: [
      '$2a$10$1rnuna3GBduBy1NQuOpnWODqBfl8CZHeULuBThNfAvkOYDRRQR1Zi',
      '$2a$10$F6LVgXa8.t95H0Fikr6nG.aEMgIQRXlFpzMvAjbO7ag3fny9GGS3i',
      '$2a$10$ex57hkfuMLwYsdG8ru/4teh48kHCSv0HPLPjhhHsEB3NqXiOi7RQS',
      '$2a$10$2B/HAJ3MeoxGQgqLM6GDlOBqd.2uzLPi1VznXlrXcayLixSaRIWqC'
    ]
  },
  {
    name: 'PHPFUSION',
    type: Type.PHPFUSION,
    vectors: [
      { hash: 'f7a606c4eb3fcfbc382906476e05b06f21234a77d1a4eacc0f93f503deb69e70', salt: '6cd1c97c55cb' },
      { hash: '8a9b7bb706a3347e5f684a7cb905bfb26b9a0d099358064139ab3ed1a66aeb2b', salt: 'd6012370b73f' },
      { hash: '43f2f23f44c8f89e2dbf06050bc8c77dbcdf71a7b5d28c87ec657d474e63d62d', salt: 'f75400a209a4' },
      { hash: '4e7f4eb7e3653d7460f1cf590def4153c6fcdf8b8e16fb95538fdf9e54a95245', salt: 'd552e0f5b23a' }
    ]
  },
  {
    name: 'ROYALAUTH',
    type: Type.ROYALAUTH,
    vectors: [
      '5d21ef9236896bc4ac508e524e2da8a0def555dac1cdfc7259d62900d1d3f553826210c369870673ae2cf1c41abcf4f92670d76af1db044d33559324f5c2a339',
      'ecc685f4328bc54093c086ced66c5c11855e117ea22940632d5c0f55fff84d94bfdcc74e05f5d95bbdd052823a7057910748bc1c7a07af96b3e86731a4f11794',
      '2c0b4674f7c2c266db13ae4382cbeee3083167a774f6e73793a6268a0b8b2c3c6b324a99596f4a7958e58c5311c77e25975a3b517ce17adfc4eaece821e3dd19',
      'f7bdc87552f7f7d19b68de5e6be6e48f4a6f277d9a5b00f470958062ab3a82b6c62ab8df86ef38636a632e10ef7bf8e3b5cafe8af53bb628919a84676ee0b4b7'
    ]
  },
  {
    name: 'SALTED2MD5',
    type: Type.SALTED2MD5,
    vectors: [
      { hash: '9f3d13dc01a6fe61fd669954174399f3', salt: '9b5f5749' },
      { hash: 'b28c32f624a4eb161d6adc9acb5bfc5b', salt: 'f750ba32' },
      { hash: '38dcb83cc68424afe3cda012700c2bb1', salt: 'eb2c3394' },
      { hash: 'ad25606eae5b760c8a2469d65578ac39', salt: '04eee598' }
    ]
  },
  {
    name: 'SALTEDSHA512',
    type: Type.SALTEDSHA512,
    vectors: [
      { hash: 'dea7a37cecf5384ae8e347fd1411efb51364b6ba1b328695de3b354612c1d7010807e8b7051c40f740e498490e1f133e2c2408327d13fbdd68e1b1f6d548e624', salt: '29f8a3c52147f987fee7ba3e0fb311bd' },
      { hash: '7c06225aac574d2dc7c81a2ed306637adf025715f52083e05bdab014faaa234e24a97d0e69ea0108dfa77cc9228e58be319ee677e679b5d1ad168d40e50a42f6', salt: '8ea37b85d020b98f60c0fe9b8ec9296c' },
      { hash: '55711adbe03c9616f3505f0d57077fdd528c32243eb6f9840c1a6ff9e553940d6b89790750ebd52ebda63ca793fbe9980d54057af40836820c648750fe22d49c', salt: '9f58079631ef21d32b4710694f1f461b' },
      { hash: '29dc5be8702975ea4563ed3de5b145e2d2f1c37ae661bbe0d3e94d964402cf09d539d65f3b90ff6921ea3d40727f76fb38fb34d1e5c2d62238c4e0203efc372f', salt: '048bb76168265d906f1fd1f81d0616a9' }
    ]
  },
  {
    name: 'SHA1',
    type: Type.SHA1,
    vectors: [
      '5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8',
      '285d0c707f9644b75e1a87a62f25d0efb56800f0',
      'a42ef8e61e890af80461ca5dcded25cbfcf407a4',
      '64a8fb6e043105ba6cf3f2d63d59ca24d80aabbb'
    ]
  },
  {
    name: 'SHA256',
    type: Type.SHA256,
    vectors: [
      '$SHA$11aa0706173d7272$dbba96681c2ae4e0bfdf226d70fbbc5e4ee3d8071faa613bc533fe8a64817d10',
      '$SHA$3c72a18a29b08d40$8e50a7a4f69a80f4893dc921eac84bd74b3f9ebfa22908302c9965eac3aa45e5',
      '$SHA$584cea1cfab90030$adc006330e73d81e463fe02a4fe9b17bdbbcc05955bff72fb27cf2089f0b3859',
      '$SHA$0b503d90dd9949d4$ba70c330242e0daa9a154ec9f4cce7f01dd05aff489d37c653e36a507c74d84f'
    ]
  },
  {
    name: 'SHA512',
    type: Type.SHA512,
    vectors: [
      'b109f3bbbc244eb82441917ed06d618b9008dd09b3befd1b5e07394c706a8bb980b1d7785e5976ec049b46df5f1326af5a2ea6d103fd07c95385ffab0cacbc86',
      'ae9942149995a8171391625b36da134d5e288c721650d7c8d2d464fb49a49f3f551e4916ab1e097d9dd1201b01d69b1dccdefa3d2524a66092fb61b3df6e7e71',
      '8c4f3df78db191142d819a72c16058b9e1ea41ae9b1649e1184eb89e30344c51c9c71039c483cf2f1b76b51480d8459d7eb3cfbaa24b07f2041d1551af4ead75',
      '9db561d04daa6086538444181f1a2ed180bbc5191df2a50c5c1be0c62b510e1dc32936c259e7138d4aa544ce5b60820fa4ead0362aeef730f86d360dc325d824'
    ]
  },
  {
    name: 'SMF',
    type: Type.SMF,
    extra: 'Test_Player00',
    vectors: [
      '9b361c66977bb059d460a20d3c21fb3394772df5',
      '31a560bdd095a837945d46add1605108ba87b268',
      '8d4b84544e0891be8c183fe9b1003cfac18c51a1',
      '03cca5af1eb0a93be47777651b2e7be4fd5d537d'
    ]
  },
  {
    name: 'WBB3',
    type: Type.WBB3,
    vectors: [
      { hash: '8df818ef7d56075ab2744f74b98ad68a375ccac4', salt: 'b7415b355492ea60314f259a35733a3092c03e3f' },
      { hash: '106da5cf5df92cb845e12cf62cbdb5235b6dc693', salt: '6110f19b2b52910dccf592a19c59126873f42e69' },
      { hash: '940a9fb7acec0178c6691e8b3c14bd7d789078b1', salt: 'f9dd501ff3d1bf74904f9e89649e378429af56e7' },
      { hash: '0fa12e8d96c9e95f73aa91f3b76f8cdc815ec8a5', salt: '736be8669f6159ddb2d5b47a3e6428cdb8b324de' }
    ]
  },
  {
    name: 'WBB4',
    type: Type.WBB4,
    vectors: [
      '$2a$08$7DGr.wROqEPe0Z3XJS7n5.k.QWehovLHbpI.UkdfRb4ns268WsR6C',
      '$2a$08$yWWVUA4PB4mqW.0wyIvV3OdoH492HuLk5L3iaqUrpRK2.2zn08d/K',
      '$2a$08$EHXUFt7bTT9Fnsu22KWvF.QDssiosV8YzH8CyWqulB/ckOA7qioJG',
      '$2a$08$ZZu5YH4zwpk0cr2dOYZpF.CkTKMvCBOAtTbAH7AwnOiL.n0mWkgDC'
    ]
  },
  {
    name: 'WHIRLPOOL',
    type: Type.WHIRLPOOL,
    vectors: [
      '74DFC2B27ACFA364DA55F93A5CAEE29CCAD3557247EDA238831B3E9BD931B01D77FE994E4F12B9D4CFA92A124461D2065197D8CF7F33FC88566DA2DB2A4D6EAE',
      '819B4CBD26508E39EA76BFE102DCF2ACC87A446747CAB0BD88522B0822A724583E81B6A4BD2CE255DB694E530B659F47D434EEB50344A02F50B64414C9671583',
      '71ECB0E5AEAB006F5336348076AA6A8E46075AEC9E010C7055BA1334B57746F2A9D8A8799BDD9B7EB4AB7544A59D25F469C8BCA2067508ACBA62A929260A1E17',
      'CBFEFB3DD7FC6D7F88E006955CFFE07758C74216A825A355D67AE352DA99D8F17FA00CB5CB6875A90BAB4992121E786F57E7B3602232002752925E4DC545C414'
    ]
  },
  {
    name: 'WORDPRESS',
    type: Type.WORDPRESS,
    vectors: [
      '$P$B9wyjxuU4yrfjnnHNGSzH9ti9CC0Os1',
      '$P$BjzPjjzPjjkRzvGGRTyYu0sNqcz6Ci0',
      '$P$BjzPjjzPjrAOyB1V0WFdpisgCTFx.N/',
      '$P$BjzPjxxyjp2QdKcab/oTW8l/W0AgE21'
    ]
  },
  {
    name: 'XAUTH',
    type: Type.XAUTH,
    vectors: [
      'e54d4916577410d26d2f6e9362445463dab9ffdff9a67ed3b74d3f2312bc8fab84f653fcb88ad8338793ef8a6d0a1162105e46ec24f0dcb52355c634e3e6439f45444b09c715',
      'd54489a4fd4732ee03d56810ab92944096e3d49335266adeecfbc12567abb3ff744761b33a1fcc4d04739e377775c788e4baace3caf35c7b9176b82b1fe3472e4cbdc5a43214',
      'ce6404c1092fb5abf0a72f9c4327bfe8f4cdc4b8dc90ee6ca35c42b8ae9481b89c2559bb60b99ff2b57a102cfced40b8e2f5ef481400c9e6f79445017fc763b1cc27f4c2df36',
      '73074fe3f5503677ab9c5a1885b46a8b6fb249453317da08d86312c20e7b326e84f615e1b594c71129d2d1020400a89838e44653dc02d1799886e522a2789fbe1df6e70b7ffb'
    ]
  },
  {
    name: 'XFBCRYPT',
    type: Type.XFBCRYPT,
    vectors: [
      '$2a$10$UtuON/ZG.x8EWG/zQbryB.BHfQVrfxk3H7qykzP.UJQ8YiLjZyfqq',
      '$2a$10$Q.ocUo.YtHTdI4nu3pcpKun6BILcmWHm541ANULucmuU/ps1QKY4K',
      '$2a$10$yHjm02.K4HP5iFU1F..yLeTeo7PWZVbKAr/QGex5jU4.J3mdq/uuO',
      '$2a$10$joIayhGStExKWxNbiqMMPOYFSpQ76HVNjpOB7.QwTmG5q.TiJJ.0e'
    ]
  }
];

test('Official AuthMeReloaded Java test vectors verify accurately', () => {
  for (const suite of OFFICIAL_VECTORS) {
    for (let i = 0; i < GIVEN_PASSWORDS.length; i++) {
      const password = GIVEN_PASSWORDS[i];
      const vector = suite.vectors[i];

      assert.equal(
        authme.decrypt(suite.type, password, vector, suite.extra),
        true,
        `${suite.name} failed decrypt for password[${i}]`
      );
      assert.equal(
        authme.decrpyt(suite.type, password, vector, suite.extra),
        true,
        `${suite.name} failed decrpyt alias for password[${i}]`
      );
      assert.equal(
        authme.verify(suite.type, password, vector, suite.extra),
        true,
        `${suite.name} failed verify for password[${i}]`
      );
      assert.equal(
        authme.decrypt(suite.type, `${password}_wrong`, vector, suite.extra),
        false,
        `${suite.name} falsely accepted wrong password[${i}]`
      );
    }
  }
});

test('PhpBB supports legacy phpass $H$ and plain ISO-8859-1 MD5', () => {
  const phpassVectors = {
    password: '$H$7MaSGQb0xe3Fp/a.Q.Ewpw.UKfCv.t0',
    PassWord1: '$H$7ESfAVjzqajC7fJFcZKZIhyds41MuW.',
    '&^%te$t?Pw@_': '$H$7G65SXRPbR69jLg.qZTjtqsw36Ciw7.',
    'âË_3(íù*': '$H$7Brcg8zO9amr2SHVgz.pFxprDu40v4/'
  };
  for (const [pwd, hash] of Object.entries(phpassVectors)) {
    assert.equal(authme.verify(Type.PHPBB, pwd, hash), true);
    assert.equal(authme.verify(Type.PHPBB, `${pwd}x`, hash), false);
  }

  const md5Vectors = {
    password: '5f4dcc3b5aa765d61d8327deb882cf99',
    PassWord1: 'f2126d405f46ed603ff5b2950f062c96',
    '&^%te$t?Pw@_': '0833dcd2bc741f90c46bbac5498fd08f',
    'âË_3(íù*': 'e7412bf1a9d312dc2901c3101a097abe'
  };
  for (const [pwd, hash] of Object.entries(md5Vectors)) {
    assert.equal(authme.verify(Type.PHPBB, pwd, hash), true);
  }
});

test('Pbkdf2 supports arbitrary round counts', () => {
  const hash =
    'pbkdf2_sha256$4128$3469b0d48b702046$DC8A54351008C6054E12FB19E0BF8A4EA6D4165E0EDC97A1ECD15231037C382DE5BF85D07D5BC9D1ADF9BBFE4CE257C6059FB1B9FF65DB69D8B205F064BE0DA9';
  assert.equal(authme.verify(Type.PBKDF2, 'PassWord1', hash), true);
  assert.equal(authme.verify(Type.PBKDF2, 'password', hash), false);
});

test('Round-trip encrypt and decrypt works for every supported algorithm', () => {
  const allTypes = authme.listAlgorithms();
  assert.equal(allTypes.length, 31);

  for (const algoType of allTypes) {
    if (algoType === Type.TWO_FACTOR) {
      const secret = authme.encrypt(Type.TWO_FACTOR);
      assert.equal(typeof secret, 'string');
      assert.equal(secret.length, 16);
      const now = 1_700_000_000_000;
      const step = Math.floor(now / 30_000);
      const code = String(authme.helpers.twoFactor.generateTotpCode(secret, step)).padStart(6, '0');
      assert.equal(authme.decrypt(Type.TWO_FACTOR, code, secret, { timestampMs: now }), true);
      assert.equal(authme.decrypt(Type.TWO_FACTOR, 'notA_number!', secret, { timestampMs: now }), false);
      assert.equal(authme.decrypt(Type.TWO_FACTOR, '12345', '!@&#@!(*&@', { timestampMs: now }), false);
      continue;
    }

    const info = authme.getAlgorithmInfo(algoType);
    const passwords = info.asciiRestricted ? INTERNAL_PASSWORDS.slice(0, 3) : INTERNAL_PASSWORDS;

    for (const password of passwords) {
      const extra = info.requiresUsername ? 'TestPlayer' : undefined;
      const encrypted = authme.encrypt(algoType, password, extra);

      if (info.hasSeparateSalt) {
        assert.equal(typeof encrypted, 'object');
        assert.equal(typeof encrypted.hash, 'string');
        assert.equal(typeof encrypted.salt, 'string');
        assert.ok(encrypted.hash.length > 0);
        assert.ok(encrypted.salt.length > 0);

        // Verify passing full object, DB row { password, salt }, and separate args
        assert.equal(authme.decrypt(algoType, password, encrypted, extra), true);
        assert.equal(
          authme.decrypt(algoType, password, { password: encrypted.hash, salt: encrypted.salt }, extra),
          true
        );
        if (!info.requiresUsername) {
          assert.equal(authme.decrypt(algoType, password, encrypted.hash, encrypted.salt), true);
        }
      } else {
        assert.equal(typeof encrypted, 'string');
        assert.ok(encrypted.length > 0);
        assert.equal(authme.decrypt(algoType, password, encrypted, extra), true);
      }

      if (password !== password.toLowerCase()) {
        assert.equal(authme.decrypt(algoType, password.toLowerCase(), encrypted, extra), false);
      }
      if (password !== password.toUpperCase()) {
        assert.equal(authme.decrypt(algoType, password.toUpperCase(), encrypted, extra), false);
      }
    }
  }
});

test('Malformed hashes never throw and return false', () => {
  for (const algoType of authme.listAlgorithms()) {
    const info = authme.getAlgorithmInfo(algoType);
    const extra = info.requiresUsername ? 'player' : info.hasSeparateSalt ? 'testSalt' : undefined;
    for (const bogus of BOGUS_HASHES) {
      assert.equal(authme.verify(algoType, 'Password', bogus, extra), false);
    }
  }
});

test('Exact database output formats and options match AuthMeReloaded', () => {
  // SHA256: $SHA$<16 hex>$<64 hex>
  const sha = authme.encrypt(Type.SHA256, 'sifre123');
  assert.match(sha, /^\$SHA\$[0-9a-f]{16}\$[0-9a-f]{64}$/);
  assert.equal(authme.decrypt(Type.SHA256, 'sifre123', sha), true);

  // SHA256 deterministic with explicit salt
  const shaDet = authme.encrypt(Type.SHA256, 'password', '11aa0706173d7272');
  assert.equal(shaDet, '$SHA$11aa0706173d7272$dbba96681c2ae4e0bfdf226d70fbbc5e4ee3d8071faa613bc533fe8a64817d10');

  // BCRYPT default 12 rounds, custom 8 rounds, and raw 16-char salt support
  assert.match(authme.encrypt(Type.BCRYPT, 'test'), /^\$2a\$12\$/);
  assert.match(authme.encrypt(Type.BCRYPT, 'test', 8), /^\$2a\$08\$/);
  const rawSalt = authme.generateSalt(Type.BCRYPT);
  assert.equal(rawSalt.length, 16);
  const bcWithRawSalt = authme.encrypt(Type.BCRYPT, 'test', rawSalt);
  assert.equal(authme.decrypt(Type.BCRYPT, 'test', bcWithRawSalt), true);

  // BCRYPT2Y & PHPBB default $2y$10$
  assert.match(authme.encrypt(Type.BCRYPT2Y, 'test'), /^\$2y\$10\$/);
  assert.match(authme.encrypt(Type.PHPBB, 'test'), /^\$2y\$10\$/);

  // IPB4 $2a$13$ + 22-char separate salt
  const ipb4 = authme.encrypt(Type.IPB4, 'test');
  assert.match(ipb4.hash, /^\$2a\$13\$/);
  assert.equal(ipb4.salt.length, 22);
  assert.equal(ipb4.hash.slice(7, 29), ipb4.salt);

  // PBKDF2 default 10000 rounds + 128 uppercase hex
  const pb = authme.encrypt(Type.PBKDF2, 'test');
  assert.match(pb, /^pbkdf2_sha256\$10000\$[0-9a-f]{16}\$[0-9A-F]{128}$/);

  // PBKDF2DJANGO 24000 rounds + 12 hex salt + base64
  const dj = authme.encrypt(Type.PBKDF2DJANGO, 'test');
  assert.match(dj, /^pbkdf2_sha256\$24000\$[0-9a-f]{12}\$[A-Za-z0-9+/=]{44}$/);

  // CRAZYCRYPT1 lowercases username like PasswordSecurity.java by default
  const ccUpper = authme.encrypt(Type.CRAZYCRYPT1, 'secret', 'Steve');
  const ccLower = authme.encrypt(Type.CRAZYCRYPT1, 'secret', 'steve');
  assert.equal(ccUpper, ccLower);
  assert.equal(authme.decrypt(Type.CRAZYCRYPT1, 'secret', ccUpper, 'STEVE'), true);

  // SMF 4-char [0-9a-z] salt
  const smf = authme.encrypt(Type.SMF, 'secret', 'Steve');
  assert.match(smf.salt, /^[0-9a-z]{4}$/);
  assert.equal(authme.decrypt(Type.SMF, 'secret', smf, 'steve'), true);

  // SALTED2MD5 configurable salt length
  const s2md5 = authme.encrypt(Type.SALTED2MD5, 'secret', 16);
  assert.equal(s2md5.salt.length, 16);
  assert.equal(authme.decrypt(Type.SALTED2MD5, 'secret', s2md5.hash, s2md5.salt), true);

  // XENFORO alias & blob helpers
  assert.equal(Type.XENFORO, Type.XFBCRYPT);
  const xfHash = authme.encrypt(Type.XENFORO, 'secret');
  const blob = authme.helpers.xfBcrypt.serializeHash(xfHash);
  assert.equal(authme.helpers.xfBcrypt.getHashFromBlob(blob), xfHash);
  assert.equal(authme.decrypt(Type.XENFORO, 'secret', blob), true);

  // TWO_FACTOR QR URL helper
  assert.equal(
    authme.helpers.twoFactor.getQrBarcodeUrl('tester', '192.168.0.4', '3AK6Y4KWGRLJMEQW'),
    'https://www.google.com/chart?chs=130x130&chld=M%7C0&cht=qr&chl=otpauth://totp/tester@192.168.0.4%3Fsecret%3D3AK6Y4KWGRLJMEQW'
  );

  // Case-insensitive string type lookup & computeHash raw format
  const raw = authme.computeHash('sha256', 'hello');
  assert.equal(raw.salt, null);
  assert.equal(authme.decrypt('sha256', 'hello', raw.hash), true);
});

test('AuthMe export works both statically and with new AuthMe()', () => {
  const { AuthMe, Type: AuthType } = require('../src/index.js');

  const staticHash = AuthMe.encrypt(AuthType.SHA256, 'static_pass');
  assert.equal(AuthMe.decrypt(AuthType.SHA256, 'static_pass', staticHash), true);
  assert.equal(AuthMe.decrpyt(AuthType.SHA256, 'static_pass', staticHash), true);
  assert.equal(AuthMe.verify(AuthType.SHA256, 'wrong', staticHash), false);

  const instance = new AuthMe();
  const instHash = instance.encrypt(AuthType.SHA256, 'instance_pass');
  assert.equal(instance.decrypt(AuthType.SHA256, 'instance_pass', instHash), true);
  assert.equal(instance.decrpyt(AuthType.SHA256, 'instance_pass', instHash), true);
  assert.equal(instance.verify(AuthType.SHA256, 'wrong', instHash), false);

  const configured = new AuthMe({ rounds: 4 });
  const bcHash = configured.encrypt(AuthType.BCRYPT, 'cost4');
  assert.match(bcHash, /^\$2a\$04\$/);
  assert.equal(configured.decrypt(AuthType.BCRYPT, 'cost4', bcHash), true);
});
