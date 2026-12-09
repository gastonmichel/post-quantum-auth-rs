// The Node side of the interoperation tests (QA-1). tests/interop/run.sh runs it.
//
//   node interop.mjs sign <dir>                   writes node.jwks.json and node.jwt in <dir>
//   node interop.mjs verify <jwks file> <jwt file> verifies the token with jose
//
// The program uses a fixed seed and a fixed time. The signature of Node is hedged.
// Thus Node reads its own random bytes when it signs. The program uses no network.
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import * as jose from 'jose';

const NOW = 1796479391;
const ISSUER = 'https://issuer.interop.example';
const AUDIENCE = 'https://api.interop.example';
const TOKEN_TYPE = 'at+jwt';
const ALG = 'ML-DSA-65';

async function sign(dir) {
  const seed = Uint8Array.from({ length: 32 }, (_, i) => 0x10 + i);
  const key = await crypto.subtle.importKey('raw-seed', seed, { name: ALG }, true, ['sign']);
  const exported = await crypto.subtle.exportKey('jwk', key);
  const publicJwk = { kty: exported.kty, alg: exported.alg, pub: exported.pub };
  const kid = await jose.calculateJwkThumbprint(publicJwk);
  const jwks = { keys: [{ ...publicJwk, kid, use: 'sig' }] };
  const token = await new jose.SignJWT({ sub: 'user-from-node', jti: 'node-1' })
    .setProtectedHeader({ alg: ALG, kid, typ: TOKEN_TYPE })
    .setIssuer(ISSUER)
    .setAudience(AUDIENCE)
    .setIssuedAt(NOW)
    .setExpirationTime(NOW + 300)
    .sign(key);
  await writeFile(join(dir, 'node.jwks.json'), JSON.stringify(jwks));
  await writeFile(join(dir, 'node.jwt'), token);
}

async function verify(jwksFile, jwtFile) {
  const jwks = JSON.parse(await readFile(jwksFile, 'utf8'));
  const token = (await readFile(jwtFile, 'utf8')).trim();
  const keySet = jose.createLocalJWKSet(jwks);
  const options = {
    issuer: ISSUER,
    audience: AUDIENCE,
    typ: TOKEN_TYPE,
    algorithms: [ALG],
    currentDate: new Date(NOW * 1000),
    requiredClaims: ['exp'],
  };
  const { payload, protectedHeader } = await jose.jwtVerify(token, keySet, options);
  if (protectedHeader.alg !== ALG || payload.exp !== NOW + 300 || typeof payload.sub !== 'string') {
    throw new Error('the claims of the token are not the expected claims');
  }

  const [header, body, signature] = token.split('.');
  const changed = `${header}.${body}.${signature[0] === 'A' ? 'B' : 'A'}${signature.slice(1)}`;
  let refused = false;
  try {
    await jose.jwtVerify(changed, keySet, options);
  } catch (error) {
    refused = error.code === 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED';
  }
  if (!refused) {
    throw new Error('jose did not refuse a changed signature');
  }
}

const [command, ...args] = process.argv.slice(2);
if (command === 'sign' && args.length === 1) {
  await sign(args[0]);
} else if (command === 'verify' && args.length === 2) {
  await verify(args[0], args[1]);
} else {
  throw new Error('usage: interop.mjs sign <dir> | interop.mjs verify <jwks file> <jwt file>');
}
