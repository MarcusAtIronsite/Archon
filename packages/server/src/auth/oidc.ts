/**
 * Sign-in through one OIDC provider (`ARCHON_OIDC_*`), for a team whose people already have a
 * company login. It rides Better Auth's generic OAuth plugin, which registers the provider as a
 * social provider: sign-in is `POST /sign-in/social` with `provider: "oidc"`, so the OAuth
 * provider's continuation for MCP clients (its `/sign-in/social` hook) works unchanged.
 *
 * Who may sign in is the provider's answer, not an email list: a verified email on the ID token,
 * plus, when `ARCHON_OIDC_ACCESS_CLAIM` is set, one claim of the access token (verified against
 * the provider's JWKS) equal to `ARCHON_OIDC_ACCESS_CLAIM_VALUE`. Stytch needs that second check,
 * because one Stytch project also signs in every customer organization.
 *
 * The provider keeps answering after sign-in: `refresh` asks it again with the person's refresh
 * token, which is how ./oidc-membership notices someone who left the team.
 */
import type { BetterAuthPlugin } from 'better-auth';
import { APIError } from 'better-auth/api';
import { genericOAuth } from 'better-auth/plugins/generic-oauth';
import { createRemoteJWKSet, decodeJwt, jwtVerify, type JWTVerifyGetKey } from 'jose';

export const OIDC_PROVIDER_ID = 'oidc';

/** How often members are asked about again when `ARCHON_OIDC_RECHECK_SECONDS` is unset. */
const DEFAULT_RECHECK_SECONDS = 600;
const MIN_RECHECK_SECONDS = 30;

export interface OidcConfig {
  issuer: string;
  clientId: string;
  clientSecret: string;
  /** Path into the access token's claims, and the value it must hold. */
  accessClaim?: { path: string[]; value: string };
  /** Seconds between membership re-checks (./oidc-membership). */
  recheckSeconds: number;
}

/** The OIDC sign-in this install offers, or null when `ARCHON_OIDC_ISSUER` is unset. */
export function oidcConfig(env: NodeJS.ProcessEnv = process.env): OidcConfig | null {
  const issuer = env.ARCHON_OIDC_ISSUER?.trim().replace(/\/+$/, '');
  if (!issuer) return null;
  const clientId = env.ARCHON_OIDC_CLIENT_ID?.trim();
  const clientSecret = env.ARCHON_OIDC_CLIENT_SECRET?.trim();
  if (!clientId || !clientSecret) {
    throw new Error(
      'ARCHON_OIDC_ISSUER needs ARCHON_OIDC_CLIENT_ID and ARCHON_OIDC_CLIENT_SECRET.'
    );
  }
  const recheck = env.ARCHON_OIDC_RECHECK_SECONDS?.trim();
  const recheckSeconds = recheck ? Number(recheck) : DEFAULT_RECHECK_SECONDS;
  if (!Number.isInteger(recheckSeconds) || recheckSeconds < MIN_RECHECK_SECONDS) {
    throw new Error(
      `ARCHON_OIDC_RECHECK_SECONDS is a whole number of at least ${MIN_RECHECK_SECONDS}.`
    );
  }
  const claim = env.ARCHON_OIDC_ACCESS_CLAIM?.trim();
  const value = env.ARCHON_OIDC_ACCESS_CLAIM_VALUE?.trim();
  if (Boolean(claim) !== Boolean(value)) {
    throw new Error(
      'ARCHON_OIDC_ACCESS_CLAIM and ARCHON_OIDC_ACCESS_CLAIM_VALUE are set together.'
    );
  }
  if (!claim || !value) return { issuer, clientId, clientSecret, recheckSeconds };
  // A JSON array, since claim names are often URLs with dots: ["https://stytch.com/organization","organization_id"].
  const path: unknown = JSON.parse(claim);
  if (!Array.isArray(path) || path.length === 0 || !path.every(k => typeof k === 'string')) {
    throw new Error('ARCHON_OIDC_ACCESS_CLAIM is a JSON array of claim names.');
  }
  return { issuer, clientId, clientSecret, recheckSeconds, accessClaim: { path, value } };
}

/** Whether a user row is being created by this provider's sign-in callback (`/callback/:id`). */
export function isOidcCallback(
  ctx: { path?: string; params?: unknown } | null | undefined
): boolean {
  const params = ctx?.params as { id?: unknown } | undefined;
  return ctx?.path === '/callback/:id' && params?.id === OIDC_PROVIDER_ID;
}

/** What the provider answered when asked to refresh a person's tokens. */
export type OidcRefresh =
  | {
      kind: 'member';
      accessToken: string;
      refreshToken?: string;
      idToken?: string;
      accessTokenExpiresAt?: Date;
    }
  /** The provider refused the person: they are no longer on the team. */
  | { kind: 'refused'; reason: string }
  /** No answer about the person: the provider is down, or Archon's own client is misconfigured. */
  | { kind: 'unanswered'; reason: string };

export interface OidcProvider {
  plugin: BetterAuthPlugin;
  refresh(refreshToken: string): Promise<OidcRefresh>;
}

interface Discovery {
  token_endpoint: string;
  jwks_uri: string;
}

export function createOidcProvider(config: OidcConfig): OidcProvider {
  const discoveryUrl = `${config.issuer}/.well-known/openid-configuration`;
  let discovered: Promise<Discovery> | undefined;
  function discovery(): Promise<Discovery> {
    discovered ??= (async () => {
      const doc = (await (await fetch(discoveryUrl)).json()) as Partial<Discovery>;
      if (!doc.token_endpoint || !doc.jwks_uri)
        throw new Error('OIDC discovery lacks token_endpoint or jwks_uri');
      return { token_endpoint: doc.token_endpoint, jwks_uri: doc.jwks_uri };
    })().catch((err: unknown) => {
      discovered = undefined; // the next call tries again
      throw err;
    });
    return discovered;
  }
  let jwks: JWTVerifyGetKey | undefined;
  async function keys(): Promise<JWTVerifyGetKey> {
    jwks ??= createRemoteJWKSet(new URL((await discovery()).jwks_uri));
    return jwks;
  }

  /** Whether the access token, verified against the provider's keys, carries the team claim. */
  async function onTeam(accessToken: string): Promise<boolean> {
    if (!config.accessClaim) return true;
    const { payload } = await jwtVerify(accessToken, await keys(), { issuer: config.issuer });
    let held: unknown = payload;
    for (const key of config.accessClaim.path) {
      held =
        typeof held === 'object' && held !== null
          ? (held as Record<string, unknown>)[key]
          : undefined;
    }
    return held === config.accessClaim.value;
  }

  async function refresh(refreshToken: string): Promise<OidcRefresh> {
    let body: Record<string, unknown>;
    let status: number;
    try {
      const basic = btoa(
        `${encodeURIComponent(config.clientId)}:${encodeURIComponent(config.clientSecret)}`
      );
      const res = await fetch((await discovery()).token_endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
          Authorization: `Basic ${basic}`,
        },
        body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: refreshToken }),
      });
      status = res.status;
      body = ((await res.json().catch(() => ({}))) ?? {}) as Record<string, unknown>;
    } catch (err) {
      return { kind: 'unanswered', reason: err instanceof Error ? err.message : String(err) };
    }
    if (status !== 200) {
      // Only invalid_grant is about the person. invalid_client or a server error is about
      // Archon's client or the provider, and must not sign the whole team out.
      return body.error === 'invalid_grant'
        ? { kind: 'refused', reason: 'invalid_grant' }
        : {
            kind: 'unanswered',
            reason: `HTTP ${status} ${typeof body.error === 'string' ? body.error : ''}`.trim(),
          };
    }
    if (typeof body.access_token !== 'string')
      return { kind: 'unanswered', reason: 'no access_token' };
    try {
      if (!(await onTeam(body.access_token))) return { kind: 'refused', reason: 'not on the team' };
    } catch (err) {
      return { kind: 'unanswered', reason: err instanceof Error ? err.message : String(err) };
    }
    return {
      kind: 'member',
      accessToken: body.access_token,
      ...(typeof body.refresh_token === 'string' ? { refreshToken: body.refresh_token } : {}),
      ...(typeof body.id_token === 'string' ? { idToken: body.id_token } : {}),
      ...(typeof body.expires_in === 'number'
        ? { accessTokenExpiresAt: new Date(Date.now() + body.expires_in * 1000) }
        : {}),
    };
  }

  const plugin = genericOAuth({
    config: [
      {
        providerId: OIDC_PROVIDER_ID,
        name: 'SSO',
        discoveryUrl,
        clientId: config.clientId,
        clientSecret: config.clientSecret,
        scopes: ['openid', 'email', 'profile', 'offline_access'],
        pkce: true,
        requireIdTokenVerification: true,
        // Runs after Better Auth verified the ID token against the discovery JWKS and nonce.
        async getUserInfo(tokens) {
          if (!tokens.idToken) return null;
          const id = decodeJwt(tokens.idToken);
          if (id.email_verified !== true || typeof id.email !== 'string' || !id.sub) {
            throw new APIError('FORBIDDEN', { message: 'Your login has no verified email.' });
          }
          // Without one, ./oidc-membership could never notice that this person left the team.
          if (!tokens.refreshToken) {
            throw new APIError('FORBIDDEN', {
              message: 'Your login gave Archon no refresh token.',
            });
          }
          if (config.accessClaim) {
            if (!tokens.accessToken || !(await onTeam(tokens.accessToken))) {
              throw new APIError('FORBIDDEN', {
                message: 'Your login is not a member of this team.',
              });
            }
          }
          const name = typeof id.name === 'string' && id.name ? id.name : id.email.split('@')[0];
          return { id: id.sub, sub: id.sub, email: id.email, emailVerified: true, name };
        },
      },
    ],
  });

  return { plugin, refresh };
}
