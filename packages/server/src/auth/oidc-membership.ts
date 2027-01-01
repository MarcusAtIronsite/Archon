/**
 * Offboarding for OIDC sign-ins. Every `recheckSeconds`, each person who signed in through the
 * provider and still holds a web session or an MCP grant is refreshed with the provider (./oidc
 * `refresh`). A refusal ends all their sessions and grants, so removing someone at the provider
 * reaches Archon within one period. The provider's new tokens replace the stored ones, since a
 * provider may rotate refresh tokens. An unanswered check changes nothing and is logged: a
 * provider outage or a broken client secret must not sign the team out.
 */
import type { Pool } from 'pg';
import { listOAuthGrants, revokeOAuthGrant } from '@archon/core/db/oauth-grants';
import { OIDC_PROVIDER_ID, type OidcRefresh } from './oidc';

export interface OidcMember {
  userId: string;
  accountId: string;
  /** The refresh token as the provider issued it (already decrypted). */
  refreshToken: string;
}

export type OidcMemberTokens = Extract<OidcRefresh, { kind: 'member' }>;

export interface OidcMembershipStore {
  /** People with an OIDC account and a live session or MCP grant. */
  members(): Promise<OidcMember[]>;
  saveTokens(accountId: string, tokens: OidcMemberTokens): Promise<void>;
  /** End every web session and MCP grant the person holds. */
  endAccess(userId: string): Promise<void>;
}

export interface OidcRecheckResult {
  kept: number;
  ended: string[];
  unanswered: number;
}

export async function recheckOidcMembers(
  store: OidcMembershipStore,
  refresh: (refreshToken: string) => Promise<OidcRefresh>,
  log: { info(obj: object, msg: string): void; warn(obj: object, msg: string): void }
): Promise<OidcRecheckResult> {
  const result: OidcRecheckResult = { kept: 0, ended: [], unanswered: 0 };
  for (const member of await store.members()) {
    const answer = await refresh(member.refreshToken);
    switch (answer.kind) {
      case 'member':
        await store.saveTokens(member.accountId, answer);
        result.kept++;
        break;
      case 'refused':
        await store.endAccess(member.userId);
        result.ended.push(member.userId);
        log.info({ userId: member.userId, reason: answer.reason }, 'oidc.member_access_ended');
        break;
      case 'unanswered':
        result.unanswered++;
        log.warn(
          { userId: member.userId, reason: answer.reason },
          'oidc.member_recheck_unanswered'
        );
        break;
    }
  }
  return result;
}

/**
 * What the store needs from Better Auth: its own token encryption (`account.encryptOAuthTokens`,
 * whose stored format the store never guesses) and its writes to accounts and sessions.
 */
export interface AuthInternals {
  decrypt(token: string): Promise<string>;
  encrypt(token: string): Promise<string>;
  updateAccount(id: string, data: Record<string, unknown>): Promise<unknown>;
  deleteUserSessions(userId: string): Promise<unknown>;
}

export function postgresOidcMembershipStore(
  pool: Pool,
  internals: () => Promise<AuthInternals>
): OidcMembershipStore {
  return {
    async members() {
      const { rows } = await pool.query<{
        userId: string;
        accountId: string;
        refreshToken: string;
      }>(
        `SELECT a."userId", a.id AS "accountId", a."refreshToken"
           FROM remote_agent_auth_account a
          WHERE a."providerId" = $1 AND a."refreshToken" IS NOT NULL
            AND (EXISTS (SELECT 1 FROM remote_agent_auth_session s
                          WHERE s."userId" = a."userId" AND s."expiresAt" > now())
              OR EXISTS (SELECT 1 FROM remote_agent_auth_oauth_refresh_token r
                          WHERE r."userId" = a."userId" AND r.revoked IS NULL AND r."expiresAt" > now())
              OR EXISTS (SELECT 1 FROM remote_agent_auth_oauth_access_token t
                          WHERE t."userId" = a."userId" AND t.revoked IS NULL AND t."expiresAt" > now()))`,
        [OIDC_PROVIDER_ID]
      );
      const { decrypt } = await internals();
      return Promise.all(
        rows.map(async row => ({ ...row, refreshToken: await decrypt(row.refreshToken) }))
      );
    },
    async saveTokens(accountId, tokens) {
      const { encrypt, updateAccount } = await internals();
      await updateAccount(accountId, {
        accessToken: await encrypt(tokens.accessToken),
        ...(tokens.refreshToken ? { refreshToken: await encrypt(tokens.refreshToken) } : {}),
        ...(tokens.idToken ? { idToken: tokens.idToken } : {}),
        ...(tokens.accessTokenExpiresAt
          ? { accessTokenExpiresAt: tokens.accessTokenExpiresAt }
          : {}),
      });
    },
    async endAccess(userId) {
      const { deleteUserSessions } = await internals();
      await deleteUserSessions(userId);
      for (const grant of await listOAuthGrants()) {
        if (grant.userId === userId) await revokeOAuthGrant({ userId, clientId: grant.clientId });
      }
    },
  };
}
