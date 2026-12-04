// Hashes and ciphers for the stored notifications.
import * as nodeCrypto from 'node:crypto';
import { createHash as hash, createCipheriv } from 'crypto';

export function legacyId(body) {
  return hash('md5').update(body).digest('hex'); // expect: js-node-create-hash-md5
}

export function etag(body) {
  return nodeCrypto
    .createHash( // expect: js-node-create-hash-sha1
      'sha1',
    )
    .update(body)
    .digest('base64');
}

export function digestWith(algorithm, body) {
  return nodeCrypto.createHash(algorithm).update(body).digest('hex'); // expect: js-node-create-hash-selection
}

export function sealOld(key, iv, body) {
  const c = createCipheriv('des-ede3-cbc', key, iv); // expect: js-node-cipher-3des
  return Buffer.concat([c.update(body), c.final()]);
}

export function sealShort(key, iv, body) {
  const c = createCipheriv('aes-128-gcm', key, iv); // expect: js-node-cipher-aes-128
  return Buffer.concat([c.update(body), c.final(), c.getAuthTag()]);
}

export function sealWith(cipherName, key, iv, body) {
  const c = nodeCrypto.createCipheriv(cipherName, key, iv); // expect: js-node-cipher-selection
  return Buffer.concat([c.update(body), c.final()]);
}

export function sealRecord(key, iv, body) {
  const c = createCipheriv('aes-256-gcm', key, iv);
  return Buffer.concat([c.update(body), c.final(), c.getAuthTag()]);
}

export { createHash as digest } from 'node:crypto';
