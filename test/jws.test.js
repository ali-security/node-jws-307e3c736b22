/*global process*/
const Buffer = require('buffer').Buffer;
const fs = require('fs');
const test = require('tape');
const jws = require('..');

function readfile(path) {
  return fs.readFileSync(__dirname + '/' + path).toString();
}

function readstream(path) {
  return fs.createReadStream(__dirname + '/' + path);
}

const rsaPrivateKey = readfile('rsa-private.pem');
const rsaPublicKey = readfile('rsa-public.pem');
const rsaWrongPublicKey = readfile('rsa-wrong-public.pem');
const ecdsaPrivateKey = {
  '256': readfile('ec256-private.pem'),
  '384': readfile('ec384-private.pem'),
  '512': readfile('ec512-private.pem'),
};
const ecdsaPublicKey = {
  '256': readfile('ec256-public.pem'),
  '384': readfile('ec384-public.pem'),
  '512': readfile('ec512-public.pem'),
};
const ecdsaWrongPublicKey = {
  '256': readfile('ec256-wrong-public.pem'),
  '384': readfile('ec384-wrong-public.pem'),
  '512': readfile('ec512-wrong-public.pem'),
};

const BITS = ['256', '384', '512'];
const CURVES = {
  '256': '256',
  '384': '384',
  '512': '521',
};

BITS.forEach(function (bits) {
  test('HMAC using SHA-'+bits+' hash algorithm', function (t) {
    const alg = 'HS'+bits;
    const header = { alg: alg, typ: 'JWT' };
    const payload = {name: 'oh hey', value: ['one', 2, 3]};
    const secret = 'sup';
    const jwsObj = jws.sign({
      header: header,
      payload: payload,
      secret: secret
    });
    const parts = jws.decode(jwsObj);
    t.ok(jws.verify(jwsObj, secret), 'should verify');
    t.notOk(jws.verify(jwsObj, 'something else'), 'should not verify');
    t.ok(jws.verify(jwsObj, alg, secret), 'should verify with algorithm');
    t.notOk(jws.verify(jwsObj, alg, 'something else'), 'should not verify with non-matching secret');
    t.notOk(jws.verify(jwsObj, 'RS'+bits, secret), 'should not verify with non-matching algorithm');
    t.same(parts.payload, payload, 'should match payload');
    t.same(parts.header, header, 'should match header');
    t.end();
  });
});

BITS.forEach(function (bits) {
  test('RSASSA using SHA-'+bits+' hash algorithm', function (t) {
    const alg = 'RS'+bits;
    const header = { alg: alg };
    const payload = {name: 'oh hey', value: ['one', 2, 3]};
    const privateKey = rsaPrivateKey;
    const publicKey = rsaPublicKey;
    const wrongPublicKey = rsaWrongPublicKey;
    const jwsObj = jws.sign({
      header: header,
      payload: payload,
      privateKey: privateKey
    });
    const parts = jws.decode(jwsObj, { json: true });
    t.ok(jws.verify(jwsObj, publicKey), 'should verify');
    t.notOk(jws.verify(jwsObj, wrongPublicKey), 'should not verify');
    t.ok(jws.verify(jwsObj, alg, publicKey), 'should verify with algorithm');
    t.notOk(jws.verify(jwsObj, alg, wrongPublicKey), 'should not verify with non-matching public key');
    t.notOk(jws.verify(jwsObj, 'HS'+bits, publicKey), 'should not verify with non-matching algorithm');
    t.same(parts.payload, payload, 'should match payload');
    t.same(parts.header, header, 'should match header');
    t.end();
  });
});

BITS.forEach(function (bits) {
  const curve = CURVES[bits];
  test('ECDSA using P-'+curve+' curve and SHA-'+bits+' hash algorithm', function (t) {
    const alg = 'ES'+bits;
    const header = { alg: alg };
    const payload = 'oh hey';
    const privateKey = ecdsaPrivateKey['256'];
    const publicKey = ecdsaPublicKey['256'];
    const wrongPublicKey = ecdsaWrongPublicKey['256'];
    const jwsObj = jws.sign({
      header: header,
      payload: payload,
      privateKey: privateKey
    });
    const parts = jws.decode(jwsObj);
    t.ok(jws.verify(jwsObj, publicKey), 'should verify');
    t.notOk(jws.verify(jwsObj, wrongPublicKey), 'should not verify');
    t.ok(jws.verify(jwsObj, alg, publicKey), 'should verify with algorithm');
    t.notOk(jws.verify(jwsObj, alg, wrongPublicKey), 'should not verify with non-matching public key');
    t.notOk(jws.verify(jwsObj, 'HS'+bits, publicKey), 'should not verify with non-matching algorithm');
    t.same(parts.payload, payload, 'should match payload');
    t.same(parts.header, header, 'should match header');
    t.end();
  });
});

test('No digital signature or MAC value included', function (t) {
  const alg = 'none';
  const header = { alg: alg };
  const payload = 'oh hey';
  const jwsObj = jws.sign({
    header: header,
    payload: payload,
  });
  const parts = jws.decode(jwsObj);
  t.ok(jws.verify(jwsObj), 'should verify');
  t.notOk(jws.verify(jwsObj, 'anything'), 'should not verify an unsigned token when a key is supplied');
  t.ok(jws.verify(jwsObj, alg, undefined), 'should verify with algorithm');
  t.ok(jws.verify(jwsObj, alg, 'anything'), 'should still verify with algorithm');
  t.notOk(jws.verify(jwsObj, 'HS256', 'anything'), 'should not verify with non-matching algorithm');
  t.same(parts.payload, payload, 'should match payload');
  t.same(parts.header, header, 'should match header');
  t.end();
});

test('Streaming sign: HMAC', function (t) {
  const dataStream = readstream('data.txt');
  const secret = 'shhhhh';
  const sig = jws.createSign({
    header: { alg: 'HS256' },
    secret: secret
  });
  dataStream.pipe(sig.payload);
  sig.on('done', function (signature) {
    t.ok(jws.verify(signature, secret), 'should verify');
    t.ok(jws.verify(signature, 'HS256', secret), 'should verify with algorithm');
    t.end();
  });
});

test('Streaming sign: RSA', function (t) {
  const dataStream = readstream('data.txt');
  const privateKeyStream = readstream('rsa-private.pem');
  const publicKey = rsaPublicKey;
  const wrongPublicKey = rsaWrongPublicKey;
  const sig = jws.createSign({
    header: { alg: 'RS256' },
  });
  dataStream.pipe(sig.payload);

  process.nextTick(function () {
    privateKeyStream.pipe(sig.key);
  });

  sig.on('done', function (signature) {
    t.ok(jws.verify(signature, publicKey), 'should verify');
    t.notOk(jws.verify(signature, wrongPublicKey), 'should not verify');
    t.ok(jws.verify(signature, 'RS256', publicKey), 'should verify with algorithm');
    t.notOk(jws.verify(signature, 'RS256', wrongPublicKey), 'should not verify with algorithm');
    t.same(jws.decode(signature).payload, readfile('data.txt'), 'got all the data');
    t.end();
  });
});

test('Streaming sign: RSA, predefined streams', function (t) {
  const dataStream = readstream('data.txt');
  const privateKeyStream = readstream('rsa-private.pem');
  const publicKey = rsaPublicKey;
  const wrongPublicKey = rsaWrongPublicKey;
  const sig = jws.createSign({
    header: { alg: 'RS256' },
    payload: dataStream,
    privateKey: privateKeyStream
  });
  sig.on('done', function (signature) {
    t.ok(jws.verify(signature, publicKey), 'should verify');
    t.notOk(jws.verify(signature, wrongPublicKey), 'should not verify');
    t.ok(jws.verify(signature, 'RS256', publicKey), 'should verify with algorithm');
    t.notOk(jws.verify(signature, 'RS256', wrongPublicKey), 'should not verify with algorithm');
    t.same(jws.decode(signature).payload, readfile('data.txt'), 'got all the data');
    t.end();
  });
});

test('Streaming verify: ECDSA', function (t) {
  const dataStream = readstream('data.txt');
  const privateKeyStream = readstream('ec512-private.pem');
  const publicKeyStream = readstream('ec512-public.pem');
  const sigStream = jws.createSign({
    header: { alg: 'ES512' },
    payload: dataStream,
    privateKey: privateKeyStream
  });
  const verifier = jws.createVerify();
  sigStream.pipe(verifier.signature);
  publicKeyStream.pipe(verifier.key);
  verifier.on('done', function (valid) {
    t.ok(valid, 'should verify');
    t.end();
  });
});

test('Streaming verify: ECDSA, with invalid key', function (t) {
  const dataStream = readstream('data.txt');
  const privateKeyStream = readstream('ec512-private.pem');
  const publicKeyStream = readstream('ec512-wrong-public.pem');
  const sigStream = jws.createSign({
    header: { alg: 'ES512' },
    payload: dataStream,
    privateKey: privateKeyStream
  });
  const verifier = jws.createVerify({
    signature: sigStream,
    publicKey: publicKeyStream,
  });
  verifier.on('done', function (valid) {
    t.notOk(valid, 'should not verify');
    t.end();
  });
});

test('Streaming verify: ECDSA, with algorithm', function (t) {
  const dataStream = readstream('data.txt');
  const privateKeyStream = readstream('ec512-private.pem');
  const publicKeyStream = readstream('ec512-public.pem');
  const sigStream = jws.createSign({
    header: { alg: 'ES512' },
    payload: dataStream,
    privateKey: privateKeyStream
  });
  const verifier = jws.createVerify({algorithm: 'ES512'});
  sigStream.pipe(verifier.signature);
  publicKeyStream.pipe(verifier.key);
  verifier.on('done', function (valid) {
    t.ok(valid, 'should verify');
    t.end();
  });
});

test('Streaming verify: ECDSA, with algorithm and invalid key', function (t) {
  const dataStream = readstream('data.txt');
  const privateKeyStream = readstream('ec512-private.pem');
  const publicKeyStream = readstream('ec512-wrong-public.pem');
  const sigStream = jws.createSign({
    header: { alg: 'ES512' },
    payload: dataStream,
    privateKey: privateKeyStream
  });
  const verifier = jws.createVerify({
    algorithm: 'ES512',
    signature: sigStream,
    publicKey: publicKeyStream,
  });
  verifier.on('done', function (valid) {
    t.notOk(valid, 'should not verify');
    t.end();
  });
});

test('Forged HMAC signature using the RSA public key as secret', function (t) {
  const payload = 'oh hey';
  const forged = jws.sign({
    header: { alg: 'HS256' },
    payload: payload,
    secret: rsaPublicKey
  });
  const forgedLowercase = jws.sign({
    header: { alg: 'hs512' },
    payload: payload,
    secret: Buffer(rsaPublicKey)
  });
  t.notOk(jws.verify(forged, 'RS256', rsaPublicKey), 'should not verify with the expected algorithm');
  t.notOk(jws.verify(forged, rsaPublicKey), 'should not verify with a public key as HMAC secret');
  t.notOk(jws.verify(forged, Buffer(rsaPublicKey)), 'should not verify with a public key buffer as HMAC secret');
  t.notOk(jws.verify(forgedLowercase, rsaPublicKey), 'should not verify a lowercase hmac algorithm');
  t.end();
});

test('Forged unsigned token', function (t) {
  const payload = 'oh hey';
  const forged = jws.sign({
    header: { alg: 'none' },
    payload: payload
  });
  const forgedUppercase = jws.sign({
    header: { alg: 'NONE' },
    payload: payload
  });
  t.notOk(jws.verify(forged, 'RS256', rsaPublicKey), 'should not verify as RS256');
  t.notOk(jws.verify(forged, 'HS256', 'shhhhh'), 'should not verify as HS256');
  t.notOk(jws.verify(forged, rsaPublicKey), 'should not verify when a public key is supplied');
  t.notOk(jws.verify(forged, 'shhhhh'), 'should not verify when a secret is supplied');
  t.notOk(jws.verify(forgedUppercase, rsaPublicKey), 'should not verify an uppercase none algorithm');
  t.end();
});

test('Streaming verify: forged HMAC signature using the RSA public key as secret', function (t) {
  const forged = jws.sign({
    header: { alg: 'HS256' },
    payload: 'oh hey',
    secret: rsaPublicKey
  });
  const verifier = jws.createVerify({
    algorithm: 'RS256',
    signature: forged,
    publicKey: rsaPublicKey,
  });
  verifier.on('done', function (valid) {
    t.notOk(valid, 'should not verify');
    t.end();
  });
});

test('Streaming verify: forged HMAC signature using the RSA public key as secret, no algorithm', function (t) {
  const forged = jws.sign({
    header: { alg: 'HS256' },
    payload: 'oh hey',
    secret: rsaPublicKey
  });
  const verifier = jws.createVerify({
    signature: forged,
    publicKey: readstream('rsa-public.pem'),
  });
  verifier.on('done', function (valid) {
    t.notOk(valid, 'should not verify');
    t.end();
  });
});

test('Streaming verify: forged unsigned token', function (t) {
  const forged = jws.sign({
    header: { alg: 'none' },
    payload: 'oh hey'
  });
  const verifier = jws.createVerify({
    algorithm: 'RS256',
    signature: forged,
    publicKey: rsaPublicKey,
  });
  verifier.on('done', function (valid) {
    t.notOk(valid, 'should not verify');
    t.end();
  });
});

test('Streaming verify: forged unsigned token, no algorithm', function (t) {
  const forged = jws.sign({
    header: { alg: 'none' },
    payload: 'oh hey'
  });
  const verifier = jws.createVerify({
    signature: forged,
    publicKey: readstream('rsa-public.pem'),
  });
  verifier.on('done', function (valid) {
    t.notOk(valid, 'should not verify');
    t.end();
  });
});

test('jws.decode: not a jws signature', function (t) {
  t.same(jws.decode('some garbage string'), null);
  t.same(jws.decode('http://sub.domain.org'), null);
  t.end();
});

test('jws.decode: with a bogus header ', function (t) {
  const header = Buffer('oh hei').toString('base64');
  const payload = Buffer('sup').toString('base64');
  const sig = header + '.' + payload + '.';
  const parts = jws.decode(sig);
  t.same(parts, null);
  t.end();
});

test('jws.decode: missing algo in header', function (t) {
  const header = Buffer('{"something":"not an algo"}').toString('base64');
  const payload = Buffer('sup').toString('base64');
  const sig = header + '.' + payload + '.';
  try { jws.verify(sig, 'whatever') }
  catch (e) {
    t.same(e.code, 'MISSING_ALGORITHM');
  }
  t.end();
});

test('jws.verify: missing or invalid algorithm', function (t) {
  const header = Buffer('{"something":"not an algo"}').toString('base64');
  const payload = Buffer('sup').toString('base64');
  const sig = header + '.' + payload + '.';
  t.plan(3);
  try { jws.verify(sig) }
  catch (e) {
    t.same(e.code, 'MISSING_ALGORITHM');
  }
  try { jws.verify(sig, undefined, 'whatever') }
  catch (e) {
    t.same(e.code, 'MISSING_ALGORITHM');
  }
  try { jws.verify(sig, 'whatever', 'whatever') }
  catch (e) {
    t.ok(e.message.match('"whatever" is not a valid algorithm.'));
  }
});


test('jws.isValid', function (t) {
  const valid = jws.sign({ header: { alg: 'hs256' }, payload: 'hi', secret: 'shhh' });
  const invalid = (function(){
    const header = Buffer('oh hei').toString('base64');
    const payload = Buffer('sup').toString('base64');
    return header + '.' + payload + '.';
  })();
  t.same(jws.isValid('http://sub.domain.org'), false);
  t.same(jws.isValid(invalid), false);
  t.same(jws.isValid(valid), true);
  t.end();
});

test('Streaming sign: HMAC with empty secret buffer', function (t) {
  const dataStream = readstream('data.txt');
  const secret = Buffer(0);
  const sig = jws.createSign({
    header: { alg: 'HS256' },
    secret: secret
  });
  dataStream.pipe(sig.payload);
  sig.on('done', function (signature) {
    t.ok(jws.verify(signature, 'HS256', secret), 'should verify');
    t.end();
  }).sign();
});

test('Streaming sign: HMAC with empty secret string', function (t) {
  const dataStream = readstream('data.txt');
  const secret = '';
  const sig = jws.createSign({
    header: { alg: 'HS256' },
    secret: secret
  });
  dataStream.pipe(sig.payload);
  sig.on('done', function (signature) {
    t.ok(jws.verify(signature, 'HS256', secret), 'should verify');
    t.end();
  }).sign();
});

test('Streaming sign: HMAC with undefined secret', function (t) {
  try {
    jws.createSign({
      header: { alg: 'HS256' },
      secret: undefined
    });
    t.fail('should have errored');
    t.end();
  } catch (error) {
    t.equal(error.name, 'TypeError');
    t.equal(error.message, 'secret must be a string or buffer or a KeyObject');
    t.end();
  }
});

test('Streaming sign: HMAC with null secret', function (t) {
  try {
    jws.createSign({
      header: { alg: 'HS256' },
      secret: null
    });
    t.fail('should have errored');
    t.end();
  } catch (error) {
    t.equal(error.name, 'TypeError');
    t.equal(error.message, 'secret must be a string or buffer or a KeyObject');
    t.end();
  }
});

test('Streaming verify: HMAC with empty secret buffer', function (t) {
  const secret = Buffer(0);
  jws.createVerify({
    signature: 'eyJhbGciOiJIUzI1NiJ9.b25lLCB0d28sIHRocmVlCg.V1oQ0aq6FgAoe7C2TORtYpQAbYzJoFNFZlJkTlF1e60',
    algorithm: 'HS256',
    secret: secret
  }).on('done', function (valid, decoded) {
    t.ok(valid);
    t.same(decoded.payload, readfile('data.txt'));
    t.end();
  }).verify();
});

test('Streaming verify: HMAC with empty secret string', function (t) {
  const secret = '';
  jws.createVerify({
    signature: 'eyJhbGciOiJIUzI1NiJ9.b25lLCB0d28sIHRocmVlCg.V1oQ0aq6FgAoe7C2TORtYpQAbYzJoFNFZlJkTlF1e60',
    algorithm: 'HS256',
    secret: secret
  }).on('done', function (valid, decoded) {
    t.ok(valid);
    t.same(decoded.payload, readfile('data.txt'));
    t.end();
  }).verify();
});

test('Streaming verify: HMAC with undefined secret', function (t) {
  try {
    jws.createVerify({
      signature: 'eyJhbGciOiJIUzI1NiJ9.b25lLCB0d28sIHRocmVlCg.V1oQ0aq6FgAoe7C2TORtYpQAbYzJoFNFZlJkTlF1e60',
      algorithm: 'HS256',
      secret: undefined
    });
    t.fail('should have errored');
    t.end();
  } catch (error) {
    t.equal(error.name, 'TypeError');
    t.equal(error.message, 'secret must be a string or buffer or a KeyObject');
    t.end();
  }
});

test('Streaming verify: HMAC with null secret', function (t) {
  try {
    jws.createVerify({
      signature: 'eyJhbGciOiJIUzI1NiJ9.b25lLCB0d28sIHRocmVlCg.V1oQ0aq6FgAoe7C2TORtYpQAbYzJoFNFZlJkTlF1e60',
      algorithm: 'HS256',
      secret: null
    });
    t.fail('should have errored');
    t.end();
  } catch (error) {
    t.equal(error.name, 'TypeError');
    t.equal(error.message, 'secret must be a string or buffer or a KeyObject');
    t.end();
  }
});

// Signed with an empty HMAC key, e.g. by an attacker whose `kid` makes the
// application's secret lookup come back empty.
const EMPTY_KEY_TOKEN = 'eyJhbGciOiJIUzI1NiJ9.b25lLCB0d28sIHRocmVlCg.V1oQ0aq6FgAoe7C2TORtYpQAbYzJoFNFZlJkTlF1e60';

test('Streaming verify: token signed with an empty key, undefined secret, no algorithm', function (t) {
  t.plan(2);
  const verifier = jws.createVerify({
    signature: EMPTY_KEY_TOKEN,
    secret: undefined
  });
  verifier.on('done', function (valid) {
    t.notOk(valid, 'should not verify');
  });
  t.notOk(verifier.verify(), 'should not verify');
});

test('Streaming sign: HMAC without a secret option, nothing written to the secret stream', function (t) {
  var sig;
  try {
    sig = jws.createSign({
      header: { alg: 'HS256' },
      payload: 'oh hey'
    });
  } catch (error) {
    t.fail('should not throw before a secret can be streamed');
    return t.end();
  }
  sig.on('done', function () {
    t.fail('should not sign with an empty key');
  });
  try {
    sig.sign();
    t.fail('should have errored');
  } catch (error) {
    t.equal(error.name, 'TypeError');
    t.equal(error.message, 'secret must be a string or buffer or a KeyObject');
  }
  t.end();
});

test('Streaming verify: HMAC without a secret option, nothing written to the secret stream', function (t) {
  var verifier;
  try {
    verifier = jws.createVerify({
      algorithm: 'HS256',
      signature: EMPTY_KEY_TOKEN
    });
  } catch (error) {
    t.fail('should not throw before a secret can be streamed');
    return t.end();
  }
  verifier.on('done', function () {
    t.fail('should not verify with an empty key');
  });
  try {
    verifier.verify();
    t.fail('should have errored');
  } catch (error) {
    t.equal(error.name, 'TypeError');
    t.equal(error.message, 'secret must be a string or buffer or a KeyObject');
  }
  t.end();
});

test('Streaming verify: HMAC secret stream ended without data is an empty secret', function (t) {
  t.plan(2);
  const verifier = jws.createVerify({ signature: EMPTY_KEY_TOKEN });
  verifier.on('done', function (valid) {
    t.ok(valid, 'should verify with the empty secret');
  });
  verifier.secret.end();
  const pinned = jws.createVerify({ algorithm: 'HS256', signature: EMPTY_KEY_TOKEN });
  pinned.on('done', function (valid) {
    t.ok(valid, 'should verify with algorithm and the empty secret');
  });
  pinned.secret.end();
});

test('Streaming sign: HMAC secret stream ended without data is an empty secret', function (t) {
  const sig = jws.createSign({
    header: { alg: 'HS256' },
    payload: 'oh hey'
  });
  sig.on('done', function (signature) {
    t.ok(jws.verify(signature, 'HS256', ''), 'should verify with the empty secret');
    t.end();
  });
  sig.secret.end();
});

test('Streaming sign: HMAC, secret written to the secret stream', function (t) {
  const dataStream = readstream('data.txt');
  const secret = 'shhhhh';
  const sig = jws.createSign({
    header: { alg: 'HS256' },
  });
  dataStream.pipe(sig.payload);

  process.nextTick(function () {
    sig.secret.end(secret);
  });

  sig.on('done', function (signature) {
    t.ok(jws.verify(signature, 'HS256', secret), 'should verify with algorithm');
    t.notOk(jws.verify(signature, 'HS256', ''), 'should not verify with an empty secret');
    t.same(jws.decode(signature).payload, readfile('data.txt'), 'got all the data');
    t.end();
  });
});

test('Streaming sign: HMAC, secret piped into the secret stream', function (t) {
  const secretStream = readstream('data.txt');
  const sig = jws.createSign({
    header: { alg: 'HS256' },
    payload: 'oh hey'
  });
  secretStream.pipe(sig.secret);
  sig.on('done', function (signature) {
    t.ok(jws.verify(signature, 'HS256', readfile('data.txt')), 'should verify with algorithm');
    t.end();
  });
});

test('Streaming verify: HMAC, secret written to the secret stream', function (t) {
  const secret = 'shhhhh';
  const signature = jws.sign({
    header: { alg: 'HS256' },
    payload: 'oh hey',
    secret: secret
  });
  const verifier = jws.createVerify({ algorithm: 'HS256' });
  verifier.signature.end(signature);
  verifier.on('done', function (valid, decoded) {
    t.ok(valid, 'should verify');
    t.same(decoded.payload, 'oh hey');
    t.end();
  });
  verifier.secret.end(secret);
});

test('Streaming verify: HMAC, secret piped into the secret stream, no algorithm', function (t) {
  const signature = jws.sign({
    header: { alg: 'HS256' },
    payload: 'oh hey',
    secret: readfile('data.txt')
  });
  const verifier = jws.createVerify({ signature: signature });
  readstream('data.txt').pipe(verifier.secret);
  verifier.on('done', function (valid) {
    t.ok(valid, 'should verify');
    t.end();
  });
});
