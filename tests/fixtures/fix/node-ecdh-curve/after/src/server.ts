import https from 'https';
import { key, cert } from './creds';

export const server = https.createServer({
  ecdhCurve: 'X25519MLKEM768:X25519:P-256',
  key,
  cert,
});
