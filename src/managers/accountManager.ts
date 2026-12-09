import * as vscode from 'vscode';
import * as crypto from 'crypto';
import { TrackedAccount, StoredTokens, AccountQuota } from '../types';
import { SECRETS_PREFIX, ACCOUNTS_LIST_KEY, TOKEN_REFRESH_BUFFER_SECS } from '../constants';
import { GoogleAuthService } from '../services/googleAuth';
import { QuotaApiService } from '../services/quotaApi';
import { SharedAccountStore } from '../services/accountSync';
import { isAgyMode, readAgyIdentity, readAgyStoredSession } from '../services/agyAuth';
import { createLogger } from '../utils/logger';

const log = createLogger('AccountManager');

export class AccountManager implements vscode.Disposable {
    private static readonly TOKEN_TS_KEY = 'ag.accountTokenTimestamps';

    private accounts: TrackedAccount[] = [];
    private quotaCache = new Map<string, AccountQuota>();
    private syncInFlight = false;
    private syncQueued = false;
    private captureInFlight: Promise<boolean> | null = null;

    private _onDidChange = new vscode.EventEmitter<void>();
    public readonly onDidChange = this._onDidChange.event;

    private readonly authService = new GoogleAuthService();
    private readonly quotaApi = new QuotaApiService();
    private readonly sharedStore = new SharedAccountStore();

    constructor(private readonly context: vscode.ExtensionContext) {}

    getAuthService(): GoogleAuthService { return this.authService; }

    // --- Lifecycle ---

    async initialize(): Promise<void> {
        this.accounts = this.context.globalState.get<TrackedAccount[]>(ACCOUNTS_LIST_KEY, []);
        this.sharedStore.startWatching(() => { void this.syncWithSharedStore(); });
        void this.syncWithSharedStore()
            .then(() => this.captureActiveAgyAccount({ forceKeychain: true }))
            .catch(e => log.warn('startup sync/capture failed:', (e as Error)?.message));
    }

    dispose(): void {
        this.sharedStore.dispose();
        this._onDidChange.dispose();
    }

    /** Reconcile local globalState/SecretStorage with the cross-IDE shared account store. */
    async syncWithSharedStore(): Promise<void> {
        if (this.syncInFlight) {
            this.syncQueued = true;
            return;
        }
        this.syncInFlight = true;
        try {
            const localTokenTs = this.context.globalState.get<Record<string, number>>(AccountManager.TOKEN_TS_KEY, {});
            const result = await this.sharedStore.reconcile(
                this.accounts,
                localTokenTs,
                email => Promise.resolve(this.context.secrets.get(SECRETS_PREFIX + email)),
                (email, raw) => Promise.resolve(this.context.secrets.store(SECRETS_PREFIX + email, raw)),
                email => Promise.resolve(this.context.secrets.delete(SECRETS_PREFIX + email)),
            );

            if (result.tokenTsChanged) {
                await this.context.globalState.update(AccountManager.TOKEN_TS_KEY, result.tokenTimestamps);
            }
            if (result.accountsChanged) {
                this.accounts = result.accounts;
                await this.context.globalState.update(ACCOUNTS_LIST_KEY, this.accounts);
                for (const id of result.removedIds) {
                    this.quotaCache.delete(id);
                }
                this._onDidChange.fire();
            }
        } catch (e) {
            log.warn('syncWithSharedStore failed:', (e as Error)?.message);
        } finally {
            this.syncInFlight = false;
            if (this.syncQueued) {
                this.syncQueued = false;
                void this.syncWithSharedStore();
            }
        }
    }

    // --- Account CRUD ---

    getAccounts(): TrackedAccount[] {
        return [...this.accounts];
    }

    hasAccount(email: string): boolean {
        const target = email.trim().toLowerCase();
        return !!target && this.accounts.some(a => a.email.toLowerCase() === target);
    }

    /**
     * Auto-save the account currently signed into Antigravity 2.6+ (via native
     * IDE sign-in) so switching to another account never loses it.
     *
     * Respects explicit deletion tombstones in the shared manifest so removed
     * accounts are not resurrected unless re-authenticated after removal.
     * Returns true if a new account was captured and saved.
     */
    async captureActiveAgyAccount(opts: { expectedEmail?: string; forceKeychain?: boolean } = {}): Promise<boolean> {
        if (!isAgyMode()) return false;

        // Fast path: when we already track the active email, avoid keyring/network I/O.
        if (!opts.forceKeychain) {
            const quickEmail = opts.expectedEmail?.trim() || readAgyIdentity();
            if (quickEmail && this.hasAccount(quickEmail)) return false;
        }

        if (this.captureInFlight) return this.captureInFlight;
        this.captureInFlight = this.doCaptureActiveAgyAccount()
            .catch(e => {
                log.warn('captureActiveAgyAccount failed:', (e as Error)?.message);
                return false;
            })
            .finally(() => {
                this.captureInFlight = null;
            });
        return this.captureInFlight;
    }

    private async doCaptureActiveAgyAccount(): Promise<boolean> {
        const session = await readAgyStoredSession();
        if (!session) return false;

        const em = session.email.toLowerCase();
        if (this.hasAccount(em)) return false;

        // Do not resurrect an account the user explicitly deleted unless the
        // Antigravity token store was updated after the deletion.
        const removedAt = this.sharedStore.getRemovedAt(em);
        if (removedAt > 0 && session.updatedAt <= removedAt) {
            log.info(`captureActiveAgyAccount: skipping tombstoned account ${session.email}`);
            return false;
        }

        let accessToken = session.accessToken;
        let refreshToken = session.refreshToken;
        let expiryTimestamp = session.expiryTimestamp;

        const refreshNow = async () => {
            const refreshed = await this.authService.refreshAccessToken(refreshToken);
            accessToken = refreshed.access_token;
            refreshToken = refreshed.refresh_token || refreshToken;
            expiryTimestamp = Math.floor(Date.now() / 1000) + (refreshed.expires_in || 3600);
        };

        if (!accessToken || Date.now() / 1000 > expiryTimestamp - TOKEN_REFRESH_BUFFER_SECS) {
            await refreshNow();
        }

        let userInfo: { email: string; name: string };
        try {
            userInfo = await this.authService.fetchUserInfo(accessToken);
        } catch {
            // Access token may have been revoked/rotated early — try refreshing once.
            await refreshNow();
            userInfo = await this.authService.fetchUserInfo(accessToken);
        }

        if (!userInfo.email || userInfo.email.toLowerCase() !== em) {
            log.warn(`captureActiveAgyAccount: token owner (${userInfo.email || 'none'}) differs from stored email (${session.email}) — skipping`);
            return false;
        }

        // Another window may have synced this account while we verified with Google.
        if (this.hasAccount(em)) return false;

        const expiresIn = Math.max(60, expiryTimestamp - Math.floor(Date.now() / 1000));
        await this.upsertAccount(
            userInfo.email,
            userInfo.name,
            { access_token: accessToken, refresh_token: refreshToken, expires_in: expiresIn },
            { silent: true },
        );
        log.info(`Auto-saved signed-in Antigravity account: ${userInfo.email}`);
        return true;
    }

    getQuotaCache(): Map<string, AccountQuota> {
        return this.quotaCache;
    }

    async addAccount(): Promise<boolean> {
        const result = await this.authService.startOAuthFlow();
        if (!result) return false;

        const { tokens, userInfo } = result;
        await this.upsertAccount(userInfo.email, userInfo.name, tokens);
        return true;
    }

    async removeAccount(accountId: string): Promise<void> {
        const account = this.accounts.find(a => a.id === accountId);
        if (!account) return;

        const now = Date.now();
        await this.context.secrets.delete(SECRETS_PREFIX + account.email);
        this.accounts = this.accounts.filter(a => a.id !== accountId);
        await this.context.globalState.update(ACCOUNTS_LIST_KEY, this.accounts);
        const tokenTs = { ...this.context.globalState.get<Record<string, number>>(AccountManager.TOKEN_TS_KEY, {}) };
        delete tokenTs[account.email.toLowerCase()];
        await this.context.globalState.update(AccountManager.TOKEN_TS_KEY, tokenTs);
        this.quotaCache.delete(accountId);

        await this.sharedStore.removeAccount(account.email, now).catch(e =>
            log.warn(`shared removeAccount failed for ${account.email}:`, (e as Error)?.message));

        this._onDidChange.fire();
    }

    // --- Quota Fetching ---

    /**
     * Wall-clock ceiling for one account's quota refresh.
     *
     * A single account can otherwise hold the whole panel hostage: the refresh
     * does an OAuth renewal and then two cloud calls back to back, each with a
     * 25s timeout of its own, so one unreachable account measured 61s — and the
     * panel shows nothing until every account has settled. Past this deadline
     * we stop waiting and use whatever that account last reported.
     */
    private static readonly ACCOUNT_REFRESH_DEADLINE_MS = 12_000;

    /** Refresh quota for ALL tracked accounts in parallel */
    async refreshAllQuotas(): Promise<AccountQuota[]> {
        const results = await Promise.allSettled(
            this.accounts.map(account => this.refreshWithDeadline(account))
        );

        const quotas: AccountQuota[] = [];
        for (let i = 0; i < results.length; i++) {
            const result = results[i];
            if (result.status === 'fulfilled') {
                quotas.push(result.value);
            } else {
                quotas.push({
                    account: this.accounts[i],
                    models: [],
                    tier: null,
                    tierName: null,
                    isForbidden: false,
                    isError: true,
                    errorMessage: result.reason?.message || 'Unknown error',
                    lastUpdated: Date.now(),
                });
            }
        }

        return quotas;
    }

    /** Get valid (auto-refreshed if needed) tokens for a tracked account */
    async getValidTokensForAccount(email: string, forceRefresh = false): Promise<StoredTokens | null> {
        try {
            return await this.getValidTokens(email, forceRefresh);
        } catch { // EXPECTED: token refresh failed — caller handles null return
            return null;
        }
    }

    // --- Private ---

    /**
     * Run one account's refresh, but never wait longer than the deadline.
     *
     * On timeout we fall back to that account's last known quota rather than
     * reporting an error: stale numbers with an old timestamp are far more
     * useful than an error card, and the in-flight request is left alone — if
     * it eventually lands it populates the cache for the next cycle.
     */
    private async refreshWithDeadline(account: TrackedAccount): Promise<AccountQuota> {
        let timer: ReturnType<typeof setTimeout> | undefined;
        const deadline = new Promise<null>(resolve => {
            timer = setTimeout(() => resolve(null), AccountManager.ACCOUNT_REFRESH_DEADLINE_MS);
        });

        try {
            const quota = await Promise.race([this.refreshSingleQuota(account), deadline]);
            if (quota) return quota;
        } finally {
            if (timer) clearTimeout(timer);
        }

        const cached = this.quotaCache.get(account.id);
        if (cached) {
            log.warn(`${account.email}: quota refresh exceeded ${AccountManager.ACCOUNT_REFRESH_DEADLINE_MS}ms — showing last known data`);
            return cached;
        }
        log.warn(`${account.email}: quota refresh exceeded ${AccountManager.ACCOUNT_REFRESH_DEADLINE_MS}ms and nothing cached`);
        return {
            account,
            models: [],
            tier: null,
            tierName: null,
            isForbidden: false,
            isError: true,
            errorMessage: 'Timed out — will retry',
            lastUpdated: Date.now(),
        };
    }

    private async refreshSingleQuota(account: TrackedAccount): Promise<AccountQuota> {
        const tokens = await this.getValidTokens(account.email);
        const result = await this.quotaApi.fetchRemoteQuota(tokens.access_token, account.email);

        const quota: AccountQuota = {
            account,
            models: result.models,
            tier: result.tier,
            tierName: result.tierName,
            isForbidden: result.isForbidden,
            isError: result.isError,
            errorMessage: result.errorMessage,
            lastUpdated: Date.now(),
        };

        this.quotaCache.set(account.id, quota);
        return quota;
    }

    private async getValidTokens(email: string, forceRefresh = false): Promise<StoredTokens> {
        const json = await this.context.secrets.get(SECRETS_PREFIX + email);
        if (!json) throw new Error(`No tokens found for ${email}`);

        let tokens: StoredTokens;
        try {
            tokens = JSON.parse(json);
        } catch { /* expected: token refresh can fail for revoked accounts */
            throw new Error(`Corrupted token data for ${email}`);
        }

        // Auto-refresh if expired (with buffer) or if force-refresh requested (e.g. switch)
        if (forceRefresh || Date.now() / 1000 > tokens.expiry_timestamp - TOKEN_REFRESH_BUFFER_SECS) {
            const refreshed = await this.authService.refreshAccessToken(tokens.refresh_token);
            const rotated = Boolean(refreshed.refresh_token && refreshed.refresh_token !== tokens.refresh_token);
            const updated: StoredTokens = {
                access_token: refreshed.access_token,
                // Google may rotate refresh_token — always prefer new one if returned
                refresh_token: refreshed.refresh_token || tokens.refresh_token,
                expiry_timestamp: Math.floor(Date.now() / 1000) + (refreshed.expires_in || 3600),
            };
            await this.context.secrets.store(SECRETS_PREFIX + email, JSON.stringify(updated));
            if (rotated) {
                const account = this.accounts.find(a => a.email.toLowerCase() === email.toLowerCase());
                if (account) {
                    const now = Date.now();
                    const tokenTs = { ...this.context.globalState.get<Record<string, number>>(AccountManager.TOKEN_TS_KEY, {}) };
                    tokenTs[email.toLowerCase()] = now;
                    await this.context.globalState.update(AccountManager.TOKEN_TS_KEY, tokenTs);
                    void this.sharedStore.pushAccount(account, updated, now).catch(e =>
                        log.warn(`shared rotated token sync failed for ${email}:`, (e as Error)?.message));
                }
            }
            return updated;
        }

        return tokens;
    }

    private async storeTokens(email: string, tokens: { access_token: string; refresh_token: string; expires_in: number }): Promise<StoredTokens> {
        const stored: StoredTokens = {
            access_token: tokens.access_token,
            refresh_token: tokens.refresh_token,
            expiry_timestamp: Math.floor(Date.now() / 1000) + (tokens.expires_in || 3600),
        };
        await this.context.secrets.store(SECRETS_PREFIX + email, JSON.stringify(stored));
        return stored;
    }

    // --- Token Login & Export ---

    /** Add account by pasting a refresh token (no browser OAuth flow needed) */
    async addAccountByToken(): Promise<boolean> {
        const refreshToken = await vscode.window.showInputBox({
            title: '🔑 Add Account via Token',
            prompt: 'Paste the refresh token to add an account',
            placeHolder: '1//0e...',
            password: true,
            ignoreFocusOut: true,
        });

        if (!refreshToken?.trim()) return false;

        const token = refreshToken.trim();

        try {
            // 1. Exchange refresh_token → access_token
            const refreshResult = await this.authService.refreshAccessToken(token);

            // 2. Fetch user identity
            const userInfo = await this.authService.fetchUserInfo(refreshResult.access_token);

            // 3. Upsert account (DRY — shared with addAccount)
            const tokens = {
                access_token: refreshResult.access_token,
                refresh_token: token,
                expires_in: refreshResult.expires_in || 3600,
            };
            await this.upsertAccount(userInfo.email, userInfo.name, tokens);
            return true;
        } catch (err: any) {
            vscode.window.showErrorMessage(`❌ Token login failed: ${err.message || err}`);
            return false;
        }
    }

    /** Get refresh token for an account (for clipboard copy / sharing) */
    async getRefreshToken(accountId: string): Promise<string | null> {
        const account = this.accounts.find(a => a.id === accountId);
        if (!account) return null;

        const json = await this.context.secrets.get(SECRETS_PREFIX + account.email);
        if (!json) return null;

        try {
            const tokens: StoredTokens = JSON.parse(json);
            return tokens.refresh_token;
        } catch { /* expected: token retrieval may fail for expired accounts */
            log.warn(`Corrupted token data for ${account.email}`);
            return null;
        }
    }

    // --- DRY Helpers ---

    /**
     * Create or update an account with fresh tokens.
     * Shared by addAccount (OAuth flow) and addAccountByToken (paste flow).
     */
    private async upsertAccount(
        email: string,
        name: string | undefined,
        tokens: { access_token: string; refresh_token: string; expires_in: number },
        opts: { silent?: boolean } = {},
    ): Promise<void> {
        const now = Date.now();
        const existing = this.accounts.find(a => a.email.toLowerCase() === email.toLowerCase());
        let account: TrackedAccount;
        let stored: StoredTokens;

        if (existing) {
            account = existing;
            if (name && name !== existing.name) {
                existing.name = name;
                await this.context.globalState.update(ACCOUNTS_LIST_KEY, this.accounts);
            }
            stored = await this.storeTokens(existing.email, tokens);
            if (!opts.silent) {
                vscode.window.showInformationMessage(`✅ Token refreshed for ${existing.email}`);
            }
        } else {
            account = {
                id: crypto.randomBytes(8).toString('hex'),
                email,
                name: name || email,
                addedAt: now,
            };
            this.accounts.push(account);
            await this.context.globalState.update(ACCOUNTS_LIST_KEY, this.accounts);
            stored = await this.storeTokens(account.email, tokens);
            if (!opts.silent) {
                vscode.window.showInformationMessage(`✅ Account added: ${email}`);
            }
        }

        const tokenTs = { ...this.context.globalState.get<Record<string, number>>(AccountManager.TOKEN_TS_KEY, {}) };
        tokenTs[account.email.toLowerCase()] = now;
        await this.context.globalState.update(AccountManager.TOKEN_TS_KEY, tokenTs);

        await this.sharedStore.pushAccount(account, stored, now).catch(e =>
            log.warn(`shared pushAccount failed for ${account.email}:`, (e as Error)?.message));

        this._onDidChange.fire();
    }
}
