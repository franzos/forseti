// OAuth helpers: the backend's endpoints, PKCE (S256) and a JWT segment
// decoder. Kept dependency-free (Node's built-in `crypto` does both jobs) so
// the package surface stays `@playwright/test` + `otplib` only.
//
// `FORSETI_OAUTH_BACKEND=native` (set by `make e2e-native-oauth`) targets
// Forseti's own authorization server; unset targets Hydra. Hydra's browser
// URLs use its issuer hostname, which its CSRF cookie is scoped to.
import { createHash, randomBytes } from 'node:crypto';

export const isNativeOAuth = process.env.FORSETI_OAUTH_BACKEND === 'native';

/** The OAuth issuer: Forseti's `[self].url` on native, Hydra's issuer otherwise. */
export const ISSUER = isNativeOAuth
  ? 'http://localhost:3000'
  : 'http://host.containers.internal:4444';

export const AUTHORIZE_URL = `${ISSUER}${isNativeOAuth ? '/oauth2/authorize' : '/oauth2/auth'}`;
export const TOKEN_URL = `${ISSUER}/oauth2/token`;
export const LOGOUT_URL = `${ISSUER}/oauth2/sessions/logout`;

function base64UrlEncode(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export interface PkcePair {
  verifier: string;
  challenge: string;
}

/** RFC 7636 PKCE pair: 32-byte verifier, SHA-256 challenge. */
export function generatePkcePair(): PkcePair {
  const verifier = base64UrlEncode(randomBytes(32));
  const challenge = base64UrlEncode(createHash('sha256').update(verifier).digest());
  return { verifier, challenge };
}

/** Decode a JWT's claims (no signature check; the token comes straight from the token endpoint). */
export function decodeJwtClaims(jwt: string): Record<string, unknown> {
  const parts = jwt.split('.');
  if (parts.length !== 3) throw new Error(`not a JWT: ${jwt.slice(0, 40)}…`);
  const json = Buffer.from(parts[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString(
    'utf8',
  );
  return JSON.parse(json) as Record<string, unknown>;
}
