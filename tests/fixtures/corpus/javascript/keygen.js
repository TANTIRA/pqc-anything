'use strict';
// Key material for the notification service: device keys, the webhook signer and the
// shares of the old partner link. Keys are made at run time; none is stored here.
const crypto = require('crypto');
const { generateKeyPairSync, createECDH: makeEcdh } = require('node:crypto');

const KEY_TYPE = 'ec';

function webhookSigningKey() {
  return generateKeyPairSync('rsa', { // expect: js-node-rsa-generate-key-pair
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

function deviceKey(cb) {
  crypto.generateKeyPair(KEY_TYPE, { namedCurve: 'P-256' }, cb); // expect: js-node-ec-generate-key-pair
}

function pushKey() {
  return crypto.generateKeyPairSync('ed25519'); // expect: js-node-ed25519-generate-key-pair
}

function keyOfType(type, options) {
  return crypto.generateKeyPairSync(type, options); // expect: js-node-generate-key-pair-selection
}

function postQuantumKeys() {
  const kem = crypto.generateKeyPairSync('ml-kem-768'); // expect: js-node-ml-kem-768
  const sig = crypto.generateKeyPairSync('ml-dsa-65'); // expect: js-node-ml-dsa-65
  return { kem, sig };
}

function partnerShare() {
  const ecdh = makeEcdh('prime256v1'); // expect: js-node-create-ecdh
  return ecdh.generateKeys();
}

function legacyGroupShare() {
  const dh = crypto.createDiffieHellman(2048); // expect: js-node-create-diffie-hellman
  return dh.generateKeys();
}

function signPayload(privateKey, body) {
  const signer = crypto.createSign('RSA-SHA256'); // expect: js-node-sign-rsa
  signer.update(body);
  return signer.sign(privateKey, 'base64');
}

module.exports = {
  webhookSigningKey,
  deviceKey,
  pushKey,
  keyOfType,
  postQuantumKeys,
  partnerShare,
  legacyGroupShare,
  signPayload,
};
