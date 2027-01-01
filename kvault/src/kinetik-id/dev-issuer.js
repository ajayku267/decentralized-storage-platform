import { generateKeyPairSync } from 'node:crypto';
import { randomHex, sha256Hex, signJwtRs256 } from './crypto.js';
import { pkceChallenge } from './oidc.js';
import { Errors } from './errors.js';

const CODE_TTL_MS = 60 * 1000;
const ACCESS_TTL_MS = 15 * 60 * 1000;
const MAX_TOKENS = 2000;

// DEVELOPMENT-ONLY local OpenID Connect issuer. It produces real RS256-signed
// ID tokens and enforces Authorization Code + PKCE, single-use codes, exact
// redirect allowlists, and state/nonce binding. It is not a production IdP:
// use a conforming, independently operated OIDC provider for production.
export class DevOidcIssuer {
  #issuer;
  #clientId;
  #clientSecret;
  #redirectUris;
  #privateKey;
  #kid;
  #jwks;
  #codes = new Map();
  #accessTokens = new Map();
  #now;
  constructor({ issuer, clientId, redirectUris = [], clientSecret = null, now = Date.now }) {
    if (typeof issuer !== 'string' || !issuer || typeof clientId !== 'string' || !clientId) {
      throw new TypeError('Issuer and client ID required');
    }
    if (!Array.isArray(redirectUris) || redirectUris.length === 0 || redirectUris.some(u => typeof u !== 'string' || !u)) {
      throw new TypeError('Redirect URI allowlist required');
    }
    this.#issuer = issuer.replace(/\/+$/, '');
    this.#clientId = clientId;
    this.#clientSecret = clientSecret;
    this.#redirectUris = new Set(redirectUris);
    this.#now = now;
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    this.#privateKey = privateKey.export({ type: 'pkcs8', format: 'pem' });
    const jwk = publicKey.export({ format: 'jwk' });
    this.#kid = sha256Hex(jwk.n).slice(0, 16);
    this.#jwks = Object.freeze({
      keys: [{ kty: 'RSA', use: 'sig', alg: 'RS256', kid: this.#kid, n: jwk.n, e: jwk.e }],
    });
  }

  discovery() {
    const base = this.#issuer;
    return Object.freeze({
      issuer: base,
      authorization_endpoint: `${base}/authorize`,
      token_endpoint: `${base}/token`,
      jwks_uri: `${base}/jwks`,
      userinfo_endpoint: `${base}/userinfo`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
      code_challenge_methods_supported: ['S256'],
      scopes_supported: ['openid', 'email'],
      claims_supported: ['sub', 'iss', 'aud', 'exp', 'iat', 'nonce', 'email', 'email_verified', 'auth_time'],
    });
  }

  jwks() { return this.#jwks; }

  #prune() {
    const now = this.#now();
    for (const [key, entry] of this.#codes) {
      if (entry.expiresAt <= now || entry.used) this.#codes.delete(key);
    }
    for (const [key, entry] of this.#accessTokens) {
      if (entry.expiresAt <= now) this.#accessTokens.delete(key);
    }
  }

  // Caller must have verified the user's credentials before invoking authorize().
  authorize(params, subject) {
    if (params.client_id !== this.#clientId) throw Errors.invalidInput('Unknown client');
    if (typeof params.redirect_uri !== 'string' || !this.#redirectUris.has(params.redirect_uri)) {
      throw Errors.invalidInput('Unregistered redirect URI');
    }
    if (params.response_type !== 'code') throw Errors.invalidInput('Unsupported response type');
    const scope = typeof params.scope === 'string' ? params.scope.split(' ') : [];
    if (!scope.includes('openid')) throw Errors.invalidInput('OpenID scope required');
    if (params.code_challenge_method !== 'S256' || typeof params.code_challenge !== 'string' ||
        !/^[A-Za-z0-9_-]{43}$/.test(params.code_challenge)) {
      throw Errors.invalidInput('PKCE S256 challenge required');
    }
    if (typeof params.state !== 'string' || params.state.length < 8 || params.state.length > 256) {
      throw Errors.invalidInput('Invalid state');
    }
    if (typeof params.nonce !== 'string' || params.nonce.length < 8 || params.nonce.length > 256) {
      throw Errors.invalidInput('Invalid nonce');
    }
    if (!subject || typeof subject.accountId !== 'string' || !/^[a-f0-9]{32}$/.test(subject.accountId)) {
      throw Errors.unauthenticated('Verified subject required');
    }
    this.#prune();
    if (this.#codes.size >= MAX_TOKENS) throw Errors.rateLimited();
    const code = randomHex(32);
    this.#codes.set(code, {
      used: false,
      expiresAt: this.#now() + CODE_TTL_MS,
      clientId: params.client_id,
      redirectUri: params.redirect_uri,
      codeChallenge: params.code_challenge,
      nonce: params.nonce,
      accountId: subject.accountId,
      email: subject.email ?? null,
      emailVerified: subject.emailVerified === true,
    });
    const url = new URL(params.redirect_uri);
    url.searchParams.set('code', code);
    url.searchParams.set('state', params.state);
    return url.toString();
  }

  token(params) {
    this.#prune();
    if (params.grant_type !== 'authorization_code') throw Errors.invalidInput('Unsupported grant type');
    if (params.client_id !== this.#clientId) throw Errors.invalidInput('Unknown client');
    if (this.#clientSecret && params.client_secret !== this.#clientSecret) throw Errors.unauthenticated('Invalid client credentials');
    const entry = typeof params.code === 'string' ? this.#codes.get(params.code) : null;
    if (!entry || entry.used || entry.expiresAt <= this.#now()) throw Errors.unauthenticated('Invalid authorization code');
    if (entry.clientId !== params.client_id || entry.redirectUri !== params.redirect_uri) {
      throw Errors.unauthenticated('Invalid authorization code binding');
    }
    let challenge;
    try {
      challenge = pkceChallenge(params.code_verifier);
    } catch {
      throw Errors.invalidInput('Invalid PKCE verifier');
    }
    if (challenge !== entry.codeChallenge) throw Errors.unauthenticated('PKCE verification failed');
    entry.used = true;
    this.#codes.delete(params.code);

    const nowSeconds = Math.floor(this.#now() / 1000);
    const idToken = signJwtRs256({
      iss: this.#issuer,
      sub: entry.accountId,
      aud: entry.clientId,
      iat: nowSeconds,
      exp: nowSeconds + 900,
      auth_time: nowSeconds,
      nonce: entry.nonce,
      email: entry.email,
      email_verified: entry.emailVerified,
    }, this.#privateKey, { kid: this.#kid });
    const accessToken = randomHex(32);
    this.#accessTokens.set(accessToken, {
      accountId: entry.accountId,
      email: entry.email,
      emailVerified: entry.emailVerified,
      expiresAt: this.#now() + ACCESS_TTL_MS,
    });
    return { token_type: 'Bearer', id_token: idToken, access_token: accessToken, expires_in: 900 };
  }

  userinfo(accessToken) {
    this.#prune();
    const entry = typeof accessToken === 'string' ? this.#accessTokens.get(accessToken) : null;
    if (!entry || entry.expiresAt <= this.#now()) throw Errors.unauthenticated('Invalid access token');
    return { sub: entry.accountId, email: entry.email, email_verified: entry.emailVerified };
  }
}
