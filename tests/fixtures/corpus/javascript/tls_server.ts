// The HTTPS listener and the outbound client of the notification service.
import https from 'node:https';
import * as tls from 'tls';
import { readFileSync } from 'fs';
import type { RequestListener } from 'http';

const LEGACY_CURVES = 'P-256:P-384';

export function listen(handler: RequestListener, port: number): https.Server {
  const server = https.createServer( // expect: tls-groups
    {
      key: readFileSync(process.env.TLS_KEY_PATH ?? '/run/secrets/tls.key'),
      cert: readFileSync(process.env.TLS_CERT_PATH ?? '/run/secrets/tls.crt'),
      ecdhCurve: 'X25519MLKEM768:X25519',
      minVersion: 'TLSv1.3',
    },
    handler,
  );
  return server.listen(port);
}

export function partnerClient(host: string): tls.TLSSocket {
  return tls.connect({ host, port: 443, ecdhCurve: LEGACY_CURVES, maxVersion: 'TLSv1.2' }); // expect: tls-groups, tls-protocols
}

export function legacyContext(): tls.SecureContext {
  return tls.createSecureContext({ ecdhCurve: 'prime256v1' }); // expect: tls-groups
}
