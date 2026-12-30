import { base64urlEncode, constantTimeEqual, randomHex, sha256Hex, verifyJwtRs256 } from './crypto.js';
import { Errors } from './errors.js';

// OAuth 2.0 Authorization Code + PKCE (RFC 7636) and OpenID Connect Core
// Relying Party verification. Discovery, JWKS signature validation, issuer,
// audience, expiry, nonce, and state are all enforced; no external packages.
export function pkceChallenge(verifier) {
  if (typeof verifier !== 'string' || !/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) {
    throw Errors.invalidInput('Invalid PKCE verifier');
  }
  return base64urlEncode(Buffer.from(sha256Hex(verifier), 'hex'));
}

function assertLocalOrHttps(url, allowInsecureHttp) {
  const parsed = new URL(url);
  if (parsed.protocol === 'https:') return parsed;
  const local = ['localhost', '127.0.0.1', '::1'].includes(parsed.hostname);
  if (allowInsecureHttp && local) return parsed;
  throw new Error('Identity provider endpoints must use HTTPS');
}

export class OidcClient {
  #issuer;
  #clientId;
  #redirectUri;
  #clientSecret;
  #fetchImpl;
  #now;
  #allowInsecureHttp;
  #discovery = null;
  #jwks = null;
  #jwksFetchedAt = 0;
  constructor({ issuer, clientId, redirectUri, clientSecret = null, fetchImpl = globalThis.fetch, now = Date.now, allowInsecureHttp = false }) {
    if (typeof issuer !== 'string' || !issuer || typeof clientId !== 'string' || !clientId ||
        typeof redirectUri !== 'string' || !redirectUri) {
      throw new TypeError('Issuer, clientId and redirectUri are required');
    }
    this.#issuer = issuer.replace(/\/+$/, '');
    this.#clientId = clientId;
    this.#redirectUri = redirectUri;
    this.#clientSecret = clientSecret;
    this.#fetchImpl = fetchImpl;
    this.#now = now;
    this.#allowInsecureHttp = allowInsecureHttp;
  }

  async discover() {
    if (this.#discovery) return this.#discovery;
    const issuerUrl = assertLocalOrHttps(this.#issuer + '/', this.#allowInsecureHttp);
    const response = await this.#fetchImpl(new URL('.well-known/openid-configuration', issuerUrl).toString());
    if (!response.ok) throw new Error('OIDC discovery failed');
    const doc = await response.json();
    if (doc.issuer !== this.#issuer) throw new Error('OIDC issuer mismatch');
    for (const field of ['authorization_endpoint', 'token_endpoint', 'jwks_uri']) {
      if (typeof doc[field] !== 'string') throw new Error('OIDC discovery missing ' + field);
      assertLocalOrHttps(doc[field], this.#allowInsecureHttp);
    }
    if (!Array.isArray(doc.response_types_supported) || !doc.response_types_supported.includes('code')) {
      throw new Error('OIDC provider does not support authorization code flow');
    }
    if (!Array.isArray(doc.code_challenge_methods_supported) || !doc.code_challenge_methods_supported.includes('S256')) {
      throw new Error('OIDC provider does not support PKCE S256');
    }
    if (!Array.isArray(doc.id_token_signing_alg_values_supported) || !doc.id_token_signing_alg_values_supported.includes('RS256')) {
      throw new Error('OIDC provider does not support RS256 ID tokens');
    }
    const issuerOrigin = new URL(this.#issuer).origin;
    if (new URL(doc.authorization_endpoint).origin !== issuerOrigin ||
        new URL(doc.token_endpoint).origin !== issuerOrigin ||
        new URL(doc.jwks_uri).origin !== issuerOrigin) {
      throw new Error('OIDC endpoint origin mismatch');
    }
    this.#discovery = Object.freeze(doc);
    return this.#discovery;
  }

  async #loadJwks() {
    await this.discover();
    if (this.#jwks && this.#now() - this.#jwksFetchedAt < 5 * 60 * 1000) return this.#jwks;
    const response = await this.#fetchImpl(this.#discovery.jwks_uri);
    if (!response.ok) throw new Error('OIDC JWKS fetch failed');
    const jwks = await response.json();
    if (!jwks || !Array.isArray(jwks.keys)) throw new Error('Invalid JWKS');
    this.#jwks = jwks;
    this.#jwksFetchedAt = this.#now();
    return this.#jwks;
  }

  async createAuthorizationRequest({ state = randomHex(16), nonce = randomHex(16), scope = 'openid email' } = {}) {
    const doc = await this.discover();
    const verifier = randomHex(32); // 64 hex chars, valid RFC 7636 PKCE verifier
    const url = new URL(doc.authorization_endpoint);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('client_id', this.#clientId);
    url.searchParams.set('redirect_uri', this.#redirectUri);
    url.searchParams.set('scope', scope);
    url.searchParams.set('state', state);
    url.searchParams.set('nonce', nonce);
    url.searchParams.set('code_challenge', pkceChallenge(verifier));
    url.searchParams.set('code_challenge_method', 'S256');
    return { url: url.toString(), codeVerifier: verifier, state, nonce };
  }

  async verifyIdToken(token, { nonce } = {}) {
    const claims = verifyJwtRs256(token, await this.#loadJwks());
    const nowSeconds = Math.floor(this.#now() / 1000);
    if (claims.iss !== this.#issuer) throw new Error('Invalid ID token issuer');
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!aud.includes(this.#clientId)) throw new Error('Invalid ID token audience');
    if (!Number.isSafeInteger(claims.exp) || claims.exp <= nowSeconds - 60) throw new Error('Expired ID token');
    if (!Number.isSafeInteger(claims.iat) || claims.iat > nowSeconds + 60) throw new Error('Invalid ID token issued time');
    if (claims.exp <= claims.iat || claims.exp - claims.iat > 3600) throw new Error('Invalid ID token lifetime');
    if (typeof nonce !== 'string' || !constantTimeEqual(claims.nonce ?? '', nonce)) throw new Error('Invalid ID token nonce');
    if (typeof claims.sub !== 'string' || !claims.sub || claims.sub.length > 256) throw new Error('Invalid ID token subject');
    return Object.freeze(claims);
  }

  async exchangeCode({ code, state, expectedState, codeVerifier, expectedNonce } = {}) {
    await this.discover();
    if (typeof state !== 'string' || typeof expectedState !== 'string' || !constantTimeEqual(state, expectedState)) {
      throw Errors.invalidInput('Invalid OIDC state');
    }
    if (typeof code !== 'string' || !/^[A-Za-z0-9._~-]{8,256}$/.test(code)) throw Errors.invalidInput('Invalid authorization code');
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: this.#redirectUri,
      client_id: this.#clientId,
      code_verifier: codeVerifier,
    });
    if (this.#clientSecret) body.set('client_secret', this.#clientSecret);
    const response = await this.#fetchImpl(this.#discovery.token_endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
      body: body.toString(),
    });
    if (!response.ok) throw new Error('OIDC token exchange failed');
    const tokens = await response.json();
    if (tokens.token_type !== 'Bearer' || typeof tokens.id_token !== 'string') {
      throw new Error('Invalid OIDC token response');
    }
    const claims = await this.verifyIdToken(tokens.id_token, { nonce: expectedNonce });
    return Object.freeze({ claims, accessToken: tokens.access_token ?? null, expiresIn: tokens.expires_in ?? null });
  }
}
