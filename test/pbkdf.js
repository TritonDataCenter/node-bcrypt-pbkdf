'use strict';

var assert = require('assert');
var vm = require('vm');
var nacl = require('tweetnacl');
var bcrypt = require('../index.js');

function u8(s) { return new Uint8Array(Buffer.from(s, 'utf8')); }
function hex(b) { return Buffer.from(b).toString('hex'); }

function derive(pass, passlen, salt, saltlen, keylen, rounds, key) {
  key = key || new Uint8Array(32);
  return {
    rc: bcrypt.pbkdf(pass, passlen, salt, saltlen, key, keylen, rounds),
    key: key
  };
}

var PASS = u8('password');
var SALT = u8('salt');
var ZERO32 = hex(new Uint8Array(32));
var KAT48 = '5ba4bfc60c7ac272931458407f4c1c4936ea356c55125c5a279b791d65bf9842' +
    'd49d7e1b572a9052715ebfa9421e7e94';

var tests = {
  'known answer': function () {
    var r = derive(PASS, 8, SALT, 4, 32, 4);
    assert.strictEqual(r.rc, 0);
    assert.strictEqual(hex(r.key),
        '5bbf0cc293587f1c3635555c27796598d47e579071bf427e9d8fbe842aba34d9');
  },

  'known answer, 48 bytes': function () {
    var r = derive(PASS, 8, SALT, 4, 48, 4, new Uint8Array(48));
    assert.strictEqual(r.rc, 0);
    assert.strictEqual(hex(r.key), KAT48);
  },

  'Uint8Arrays from another realm': function () {
    var other = vm.runInNewContext('Uint8Array');
    var r = derive(new other(PASS), 8, new other(SALT), 4, 32, 4,
        new other(32));
    assert.strictEqual(r.rc, 0);
    assert.strictEqual(hex(r.key),
        '5bbf0cc293587f1c3635555c27796598d47e579071bf427e9d8fbe842aba34d9');
  },

  'Buffer arguments': function () {
    var r = derive(Buffer.from('password'), 8, Buffer.from('salt'), 4, 32, 4,
        Buffer.alloc(32));
    assert.strictEqual(r.rc, 0);
    assert.strictEqual(hex(r.key),
        '5bbf0cc293587f1c3635555c27796598d47e579071bf427e9d8fbe842aba34d9');
  },

  'length shorter than the array uses a prefix': function () {
    var a = derive(u8('abcdef'), 3, SALT, 4, 32, 1);
    var b = derive(u8('abc'), 3, SALT, 4, 32, 1);
    assert.strictEqual(a.rc, 0);
    assert.strictEqual(hex(a.key), hex(b.key));
  },

  'keylen shorter than the key array': function () {
    var r = derive(PASS, 8, SALT, 4, 16, 1);
    assert.strictEqual(r.rc, 0);
    assert.strictEqual(hex(r.key.subarray(16)), hex(new Uint8Array(16)));
    assert.notStrictEqual(hex(r.key.subarray(0, 16)), hex(new Uint8Array(16)));
  },

  'pass, salt and key must be Uint8Arrays': function () {
    assert.strictEqual(derive('password', 8, SALT, 4, 32, 4).rc, -1);
    assert.strictEqual(derive([1, 2, 3, 4], 4, SALT, 4, 32, 4).rc, -1);
    assert.strictEqual(derive(PASS, 8, 'salt', 4, 32, 4).rc, -1);
    assert.strictEqual(derive(PASS, 8, null, 4, 32, 4).rc, -1);
    assert.strictEqual(derive(undefined, 8, SALT, 4, 32, 4).rc, -1);
    assert.strictEqual(bcrypt.pbkdf(PASS, 8, SALT, 4, [], 32, 4), -1);
    assert.strictEqual(bcrypt.pbkdf(PASS, 8, SALT, 4, undefined, 32, 4), -1);
  },

  'lengths and rounds must be positive integers': function () {
    var bad = [undefined, null, NaN, 0, -1, 1.5, '4', Infinity, {}, [4], true];
    bad.forEach(function (v) {
      var what = String(v);
      assert.strictEqual(derive(PASS, v, SALT, 4, 32, 4).rc, -1,
          'passlen ' + what);
      assert.strictEqual(derive(PASS, 8, SALT, v, 32, 4).rc, -1,
          'saltlen ' + what);
      assert.strictEqual(derive(PASS, 8, SALT, 4, v, 4).rc, -1,
          'keylen ' + what);
      assert.strictEqual(derive(PASS, 8, SALT, 4, 32, v).rc, -1,
          'rounds ' + what);
    });
  },

  'lengths must not exceed the arrays': function () {
    assert.strictEqual(derive(PASS, 9, SALT, 4, 32, 4).rc, -1);
    assert.strictEqual(derive(PASS, 8, SALT, 5, 32, 4).rc, -1);
    assert.strictEqual(derive(PASS, 8, SALT, 4, 33, 4).rc, -1);
    assert.strictEqual(derive(PASS, 8, SALT, Math.pow(2, 40), 32, 4).rc, -1);
  },

  'salt and key size limits': function () {
    var big = new Uint8Array((1 << 20) + 1);
    assert.strictEqual(derive(PASS, 8, big, big.length, 32, 1).rc, -1);
    assert.strictEqual(derive(PASS, 8, big, 1 << 20, 32, 1).rc, 0);
    assert.strictEqual(
        derive(PASS, 8, SALT, 4, 1025, 1, new Uint8Array(1025)).rc, -1);
    assert.strictEqual(
        derive(PASS, 8, SALT, 4, 1024, 1, new Uint8Array(1024)).rc, 0);
  },

  'rounds are capped at MAXROUNDS': function () {
    assert.strictEqual(bcrypt.MAXROUNDS, 1024);
    assert.strictEqual(derive(PASS, 8, SALT, 4, 32, 1024).rc, 0);
    var start = Date.now();
    assert.strictEqual(derive(PASS, 8, SALT, 4, 32, 1025).rc, -1);
    assert.strictEqual(derive(PASS, 8, SALT, 4, 32, 0xffffffff).rc, -1);
    assert.strictEqual(derive(PASS, 8, SALT, 4, 32, 1e300).rc, -1);
    assert.ok(Date.now() - start < 1000);
  },

  'rejected calls overwrite the key with random bytes': function () {
    var stale = hex(Buffer.alloc(32, 0xaa));
    var a = derive(PASS, 8, SALT, 4, 32, 0, Buffer.alloc(32, 0xaa));
    var b = derive(PASS, undefined, SALT, 4, 32, 4, Buffer.alloc(32, 0xaa));
    var c = derive('password', 8, SALT, 4, 32, 4);
    assert.strictEqual(a.rc, -1);
    assert.strictEqual(b.rc, -1);
    assert.strictEqual(c.rc, -1);
    [a, b, c].forEach(function (r) {
      assert.notStrictEqual(hex(r.key), stale);
      assert.notStrictEqual(hex(r.key), ZERO32);
    });
    assert.notStrictEqual(hex(a.key), hex(b.key));
  },

  'rejected calls overwrite the whole key array': function () {
    var key = new Uint8Array(200000);
    var real = nacl.randomBytes;
    var rc;
    nacl.randomBytes = function (n) {
      var b = new Uint8Array(n);
      for (var i = 0; i < n; i++)
        b[i] = 0x5a;
      return b;
    };
    try {
      rc = bcrypt.pbkdf(PASS, 8, SALT, 4, key, 2000, 4);
    } finally {
      nacl.randomBytes = real;
    }
    assert.strictEqual(rc, -1);
    for (var i = 0; i < key.length; i++) {
      if (key[i] !== 0x5a)
        assert.fail('byte ' + i + ' was not overwritten');
    }
  }
};

var failed = 0;
Object.keys(tests).forEach(function (name) {
  try {
    tests[name]();
    console.log('ok - ' + name);
  } catch (e) {
    failed++;
    console.log('not ok - ' + name);
    console.log(e.stack);
  }
});
process.exit(failed ? 1 : 0);
