import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { createOidcProvider, isOidcCallback, oidcConfig, type OidcConfig } from './oidc';
import { recheckOidcMembers, type OidcMembershipStore } from './oidc-membership';

const base = {
  ARCHON_OIDC_ISSUER: 'https://login.example.test/',
  ARCHON_OIDC_CLIENT_ID: 'client',
  ARCHON_OIDC_CLIENT_SECRET: 'secret',
};

describe('oidcConfig', () => {
  test('off without an issuer', () => {
    expect(oidcConfig({})).toBeNull();
  });

  test('refuses an issuer without client credentials', () => {
    expect(() => oidcConfig({ ARCHON_OIDC_ISSUER: base.ARCHON_OIDC_ISSUER })).toThrow();
  });

  test('keeps a claim name that contains dots and slashes whole', () => {
    const config = oidcConfig({
      ...base,
      ARCHON_OIDC_ACCESS_CLAIM: '["https://stytch.com/organization","organization_id"]',
      ARCHON_OIDC_ACCESS_CLAIM_VALUE: 'org-1',
    });
    expect(config?.issuer).toBe('https://login.example.test');
    expect(config?.accessClaim).toEqual({
      path: ['https://stytch.com/organization', 'organization_id'],
      value: 'org-1',
    });
  });

  test('refuses a claim without its value', () => {
    expect(() => oidcConfig({ ...base, ARCHON_OIDC_ACCESS_CLAIM: '["org"]' })).toThrow();
  });

  test('re-checks every ten minutes unless told otherwise, and never faster than 30 s', () => {
    expect(oidcConfig(base)?.recheckSeconds).toBe(600);
    expect(oidcConfig({ ...base, ARCHON_OIDC_RECHECK_SECONDS: '30' })?.recheckSeconds).toBe(30);
    expect(() => oidcConfig({ ...base, ARCHON_OIDC_RECHECK_SECONDS: '5' })).toThrow();
  });
});

describe('isOidcCallback', () => {
  test('only the callback for this provider creates users past the signup posture', () => {
    expect(isOidcCallback({ path: '/callback/:id', params: { id: 'oidc' } })).toBe(true);
    expect(isOidcCallback({ path: '/callback/:id', params: { id: 'github' } })).toBe(false);
    expect(isOidcCallback({ path: '/sign-up/email' })).toBe(false);
    expect(isOidcCallback(null)).toBe(false);
  });
});

describe('refresh', () => {
  // A provider whose token endpoint answers by the refresh token it is sent.
  const ORG = 'https://stytch.com/organization';
  let server: ReturnType<typeof Bun.serve>;
  let config: OidcConfig;
  let sign: (org: string) => Promise<string>;

  beforeAll(async () => {
    const { privateKey, publicKey } = await generateKeyPair('RS256');
    const jwk = { ...(await exportJWK(publicKey)), kid: 'k1', alg: 'RS256' };
    server = Bun.serve({
      port: 0,
      async fetch(req) {
        const url = new URL(req.url);
        const issuer = `http://localhost:${server.port}`;
        if (url.pathname === '/.well-known/openid-configuration')
          return Response.json({ token_endpoint: `${issuer}/token`, jwks_uri: `${issuer}/jwks` });
        if (url.pathname === '/jwks') return Response.json({ keys: [jwk] });
        const token = new URLSearchParams(await req.text()).get('refresh_token');
        if (token === 'gone') return Response.json({ error: 'invalid_grant' }, { status: 400 });
        if (token === 'bad-client')
          return Response.json({ error: 'invalid_client' }, { status: 401 });
        if (token === 'down') return new Response('oops', { status: 503 });
        const org = token === 'moved' ? 'org-other' : 'org-staff';
        return Response.json({
          access_token: await sign(org),
          refresh_token: `${token}-next`,
          expires_in: 900,
        });
      },
    });
    const issuer = `http://localhost:${server.port}`;
    sign = org =>
      new SignJWT({ [ORG]: { organization_id: org } })
        .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
        .setIssuer(issuer)
        .setExpirationTime('15m')
        .sign(privateKey);
    config = {
      issuer,
      clientId: 'client',
      clientSecret: 'secret',
      recheckSeconds: 600,
      accessClaim: { path: [ORG, 'organization_id'], value: 'org-staff' },
    };
  });
  afterAll(() => server.stop(true));

  test('a member still on the team keeps access and gets rotated tokens', async () => {
    const answer = await createOidcProvider(config).refresh('ok');
    expect(answer.kind).toBe('member');
    expect(answer.kind === 'member' && answer.refreshToken).toBe('ok-next');
  });

  test('invalid_grant and a lost team claim refuse the person', async () => {
    const provider = createOidcProvider(config);
    expect((await provider.refresh('gone')).kind).toBe('refused');
    expect((await provider.refresh('moved')).kind).toBe('refused');
  });

  test('a broken client secret, an outage or no provider never refuse anyone', async () => {
    const provider = createOidcProvider(config);
    expect((await provider.refresh('bad-client')).kind).toBe('unanswered');
    expect((await provider.refresh('down')).kind).toBe('unanswered');
    const nowhere = createOidcProvider({ ...config, issuer: 'http://127.0.0.1:9' });
    expect((await nowhere.refresh('ok')).kind).toBe('unanswered');
  });
});

describe('recheckOidcMembers', () => {
  test('ends access only for refused members, and saves the tokens of kept ones', async () => {
    const saved: string[] = [];
    const ended: string[] = [];
    const store: OidcMembershipStore = {
      members: async () => [
        { userId: 'stays', accountId: 'a1', refreshToken: 'ok' },
        { userId: 'left', accountId: 'a2', refreshToken: 'gone' },
        { userId: 'unknown', accountId: 'a3', refreshToken: 'down' },
      ],
      saveTokens: async accountId => void saved.push(accountId),
      endAccess: async userId => void ended.push(userId),
    };
    const quiet = { info: () => undefined, warn: () => undefined };
    const result = await recheckOidcMembers(
      store,
      async token =>
        token === 'ok'
          ? { kind: 'member', accessToken: 'at' }
          : token === 'gone'
            ? { kind: 'refused', reason: 'invalid_grant' }
            : { kind: 'unanswered', reason: 'HTTP 503' },
      quiet
    );
    expect(saved).toEqual(['a1']);
    expect(ended).toEqual(['left']);
    expect(result).toEqual({ kept: 1, ended: ['left'], unanswered: 1 });
  });
});
