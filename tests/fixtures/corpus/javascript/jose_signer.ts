// Signs the push tokens of the notification service with jose, and keeps a WebCrypto key
// for the browser bridge.
import { SignJWT, jwtVerify, generateKeyPair, importPKCS8 } from 'jose';
import { webcrypto } from 'node:crypto';
import { createSign as cs, generateKeyPairSync } from 'node:crypto';

const PUSH_ALG = 'ES256'; // expect: screen-ECDSA

export async function pushKeys() {
  return generateKeyPair(PUSH_ALG);
}

export async function partnerKey() {
  const pem = process.env.PARTNER_SIGNING_KEY ?? '';
  return importPKCS8(pem, 'RS256'); // expect: screen-RSA
}

export async function signPush(claims: Record<string, unknown>, key: CryptoKey) {
  return new SignJWT(claims)
    .setProtectedHeader({ alg: PUSH_ALG })
    .setIssuedAt()
    .setExpirationTime('10m')
    .sign(key);
}

export async function verifyPartner(token: string, key: CryptoKey) {
  return jwtVerify(token, key, { algorithms: ['RS256', 'PS256'] }); // expect: screen-RSA
}

export async function bridgeKey() {
  return webcrypto.subtle.generateKey(
    {
      name: 'RSA-OAEP', // expect: screen-RSA
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['encrypt', 'decrypt'],
  );
}

export function signReceipt(body: string, privateKey: string): string {
  return cs('sha256WithRSAEncryption').update(body).sign(privateKey, 'base64'); // expect: js-node-sign-rsa
}

export function legacyKeys() {
  return generateKeyPairSync('x25519'); // expect: js-node-x25519-generate-key-pair
}
