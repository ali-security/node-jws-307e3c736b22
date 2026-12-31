/*global process, exports*/
const Buffer = require('buffer').Buffer;
const Stream = require('stream');
const util = require('util');
const base64url = require('base64url');
const jwa = require('jwa');

const ALGORITHMS = [
  'HS256', 'HS384', 'HS512',
  'RS256', 'RS384', 'RS512',
  'ES256', 'ES384', 'ES512',
];

function toString(obj) {
  if (typeof obj === 'string')
    return obj;
  if (typeof obj === 'number' || Buffer.isBuffer(obj))
    return obj.toString();
  return JSON.stringify(obj);
}

function jwsSecuredInput(header, payload) {
  const encodedHeader = base64url(toString(header));
  const encodedPayload = base64url(toString(payload));
  return util.format('%s.%s', encodedHeader, encodedPayload);
}

function jwsSign(opts) {
  const header = opts.header;
  const payload = opts.payload;
  const secretOrKey = opts.secret || opts.privateKey;
  const algo = jwa(header.alg);
  const securedInput = jwsSecuredInput(header, payload);
  const signature = algo.sign(securedInput, secretOrKey);
  return util.format('%s.%s', securedInput, signature);
}

function isObject(thing) {
  return Object.prototype.toString.call(thing) === '[object Object]';
}

function safeJsonParse(thing) {
  if (isObject(thing))
    return thing;
  try { return JSON.parse(thing) }
  catch (e) { return undefined }
}

function headerFromJWS(jwsSig) {
  const encodedHeader = jwsSig.split('.', 1)[0];
  return safeJsonParse(base64url.decode(encodedHeader));
}

function securedInputFromJWS(jwsSig) {
  return jwsSig.split('.', 2).join('.');
}

function algoFromJWS(jwsSig) {
  var err;
  const header = headerFromJWS(jwsSig);
  if (typeof header != 'object') {
    err = new Error("Invalid token: no header in signature '" + jwsSig + "'");
    err.code = "MISSING_HEADER";
    err.signature = jwsSig;
    throw err;
  }
  if (!header.alg) {
    err = new Error("Missing `alg` field in header for signature '"+ jwsSig +"'");
    err.code = "MISSING_ALGORITHM";
    err.header = header;
    err.signature = jwsSig;
    throw err;
  }
  return header.alg;
}

// Same pattern `jwa` uses to pick the signature family for an algorithm.
const ALGORITHM_FAMILY_REGEX = /(RS|ES|HS|none)(256|384|512)?/i;
const PEM_ARMOR_REGEX = /-----BEGIN [A-Z0-9 ]+-----/;

function algoFamily(algorithm) {
  if (typeof algorithm !== 'string')
    return undefined;
  const match = algorithm.match(ALGORITHM_FAMILY_REGEX);
  return match ? match[1].toLowerCase() : undefined;
}

function hasSecretOrKey(secretOrKey) {
  if (!secretOrKey)
    return false;
  if (typeof secretOrKey === 'string' || Buffer.isBuffer(secretOrKey))
    return secretOrKey.length > 0;
  return true;
}

function isPemEncoded(secretOrKey) {
  return PEM_ARMOR_REGEX.test(toString(secretOrKey));
}

// The token header must not be able to downgrade a verification: an
// unsigned ('none') token is never valid when a secret or key is supplied,
// and asymmetric key material is never used as an HMAC secret.
// See https://github.com/advisories/GHSA-gjcw-v447-2w7q (CVE-2016-1000223).
function isAllowedHeaderAlgorithm(algorithm, secretOrKey) {
  const family = algoFamily(algorithm);
  if (family === 'none')
    return !hasSecretOrKey(secretOrKey);
  if (family === 'hs' && hasSecretOrKey(secretOrKey))
    return !isPemEncoded(secretOrKey);
  return true;
}

const MSG_INVALID_SECRET = 'secret must be a string or buffer or a KeyObject';

function isHmacAlgorithm(algorithm) {
  return algoFamily(algorithm) === 'hs';
}

function headerAlgorithm(jwsSig) {
  const header = headerFromJWS(toString(jwsSig));
  return header ? header.alg : undefined;
}

// A streaming signer or verifier only has an HMAC secret when one was passed
// as an option (an empty string or buffer included), or when its secret
// stream was written to or ended. Without one, the HMAC would be computed
// with an empty key, so a token signed with an empty key would verify, e.g.
// when the secret lookup for the token comes back empty.
// See https://github.com/advisories/GHSA-869p-cjfg-cm3x (CVE-2025-65945).
function trackSecret(jwsStream, secret) {
  function supplied() {
    jwsStream.secretSupplied = true;
  }
  jwsStream.secretSupplied = secret != null;
  jwsStream.secret.once('data', supplied);
  jwsStream.secret.once('close', supplied);
}

// A secret option that is passed but empty (e.g. `secret: lookupSecret()`
// coming back undefined) is rejected right away. A secret left out of the
// options can still be written to the secret stream later.
function checkSecretOption(opts, secret, algorithm, keys) {
  if (secret != null || !isHmacAlgorithm(algorithm))
    return;
  for (var i = 0; i < keys.length; i++) {
    if (keys[i] in opts)
      throw new TypeError(MSG_INVALID_SECRET);
  }
}

function signatureFromJWS(jwsSig) {
  return jwsSig.split('.')[2];
}

function payloadFromJWS(jwsSig) {
  const payload = jwsSig.split('.')[1];
  return base64url.decode(payload);
}

const JWS_REGEX = /^[a-zA-Z0-9\-_]+?\.[a-zA-Z0-9\-_]+?\.([a-zA-Z0-9\-_]+)?$/;
function isValidJws(string) {
  if (!JWS_REGEX.test(string))
    return false;
  if (!headerFromJWS(string))
    return false;
  return true;
}

function jwsVerify(jwsSig, algorithm, secretOrKey) {
  // Legacy form: jwsVerify(jwsSig, secretOrKey), algorithm from the header.
  if (arguments.length < 3)
    return jwsVerifyWithHeaderAlgorithm(jwsSig, algorithm);
  if (!algorithm) {
    var err = new Error("Missing algorithm parameter for jws.verify");
    err.code = "MISSING_ALGORITHM";
    throw err;
  }
  jwsSig = toString(jwsSig);
  const signature = signatureFromJWS(jwsSig);
  const securedInput = securedInputFromJWS(jwsSig);
  const algo = jwa(algorithm);
  const header = headerFromJWS(jwsSig);
  if (!header || header.alg !== algorithm)
    return false;
  return algo.verify(securedInput, signature, secretOrKey);
}

function jwsVerifyWithHeaderAlgorithm(jwsSig, secretOrKey) {
  jwsSig = toString(jwsSig);
  const signature = signatureFromJWS(jwsSig);
  const securedInput = securedInputFromJWS(jwsSig);
  const algorithm = algoFromJWS(jwsSig);
  const algo = jwa(algorithm);
  if (!isAllowedHeaderAlgorithm(algorithm, secretOrKey))
    return false;
  return algo.verify(securedInput, signature, secretOrKey);
}

function jwsDecode(jwsSig, opts) {
  opts = opts || {};
  jwsSig = toString(jwsSig);
  if (!isValidJws(jwsSig))
    return null;
  const header = headerFromJWS(jwsSig);
  if (!header)
    return null;
  var payload = payloadFromJWS(jwsSig);
  if (header.typ === 'JWT' || opts.json)
    payload = JSON.parse(payload);
  return {
    header: header,
    payload: payload,
    signature: signatureFromJWS(jwsSig),
  };
}

function SignStream(opts) {
  var secret = opts.secret;
  secret = secret == null ? opts.privateKey : secret;
  secret = secret == null ? opts.key : secret;
  checkSecretOption(opts, secret, opts.header && opts.header.alg,
    ['secret', 'privateKey', 'key']);
  const secretStream = new DataStream(secret);
  this.readable = true;
  this.header = opts.header;
  this.secret = this.privateKey = this.key = secretStream;
  trackSecret(this, secret);
  this.payload = new DataStream(opts.payload);
  this.secret.once('close', function () {
    if (!this.payload.writable && this.readable)
      this.sign();
  }.bind(this));

  this.payload.once('close', function () {
    if (!this.secret.writable && this.readable)
      this.sign();
  }.bind(this));
}
util.inherits(SignStream, Stream);
SignStream.prototype.sign = function sign() {
  if (!this.secretSupplied && isHmacAlgorithm(this.header && this.header.alg))
    throw new TypeError(MSG_INVALID_SECRET);
  const signature = jwsSign({
    header: this.header,
    payload: this.payload.buffer,
    secret: this.secret.buffer,
  });
  this.emit('done', signature);
  this.emit('data', signature);
  this.emit('end');
  this.readable = false;
  return signature;
};

function VerifyStream(opts) {
  opts = opts || {};
  var secretOrKey = opts.secret;
  secretOrKey = secretOrKey == null ? opts.publicKey : secretOrKey;
  secretOrKey = secretOrKey == null ? opts.key : secretOrKey;
  checkSecretOption(opts, secretOrKey, opts.algorithm,
    ['secret', 'publicKey', 'key']);
  const secretStream = new DataStream(secretOrKey);
  this.readable = true;
  this.algorithm = opts.algorithm;
  this.secret = this.publicKey = this.key = secretStream;
  trackSecret(this, secretOrKey);
  this.signature = new DataStream(opts.signature);
  this.secret.once('close', function () {
    if (!this.signature.writable && this.readable)
      this.verify();
  }.bind(this));

  this.signature.once('close', function () {
    if (!this.secret.writable && this.readable)
      this.verify();
  }.bind(this));
}
util.inherits(VerifyStream, Stream);

function verifyStreamSignature(verifier) {
  const jwsSig = verifier.signature.buffer;
  const secretOrKey = verifier.key.buffer;
  if (verifier.algorithm) {
    if (!verifier.secretSupplied && isHmacAlgorithm(verifier.algorithm))
      throw new TypeError(MSG_INVALID_SECRET);
    return jwsVerify(jwsSig, verifier.algorithm, secretOrKey);
  }
  if (!verifier.secretSupplied && isHmacAlgorithm(headerAlgorithm(jwsSig)))
    return false;
  return jwsVerify(jwsSig, secretOrKey);
}

VerifyStream.prototype.verify = function verify() {
  const valid = verifyStreamSignature(this);
  const obj = jwsDecode(this.signature.buffer);
  this.emit('done', valid, obj);
  this.emit('data', valid);
  this.emit('end');
  this.readable = false;
  return valid;
};

function DataStream(data) {
  this.buffer = Buffer(data||0);
  this.writable = true;
  this.readable = true;
  if (!data)
    return this;
  if (typeof data.pipe === 'function')
    data.pipe(this);
  else if (data.length) {
    this.writable = false;
    process.nextTick(function () {
      this.buffer = data;
      this.emit('end', data);
      this.readable = false;
      this.emit('close');
    }.bind(this));
  }
}
util.inherits(DataStream, Stream);

DataStream.prototype.write = function write(data) {
  this.buffer = Buffer.concat([this.buffer, Buffer(data)]);
  this.emit('data', data);
};

DataStream.prototype.end = function end(data) {
  if (data)
    this.write(data);
  this.emit('end', data);
  this.emit('close');
  this.writable = false;
  this.readable = false;
};

exports.ALGORITHMS = ALGORITHMS;
exports.sign = jwsSign;
exports.verify = jwsVerify;
exports.decode = jwsDecode;
exports.isValid = isValidJws;
exports.createSign = function createSign(opts) {
  return new SignStream(opts);
};
exports.createVerify = function createVerify(opts) {
  return new VerifyStream(opts);
};
