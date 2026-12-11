/**
 * Cross-IDE tracked account synchronization.
 *
 * VS Code and Antigravity IDE each keep their own isolated globalState and
 * SecretStorage (different state.vscdb and app-scoped encryption keys).
 * Without a shared layer, accounts added or removed in one IDE never appear
 * in the other.
 *
 * Storage split (no plaintext secrets on disk):
 *   - ~/.gemini/ag-switchboard-accounts.json
 *       Account metadata (id, email, name, addedAt, tokenUpdatedAt) and
 *       deletion tombstones (removed[emailLower] = { at, refreshFp? }).
 *   - OS Credential Store (service "ag-switchboard", account = sha256(email)[0..32])
 *       One StoredTokens JSON blob (~450 B) per account — stays well below
 *       Windows Credential Manager's 2560-byte per-entry limit regardless of
 *       how many accounts are tracked.
 *
 * Each IDE mirrors synced tokens into its own VS Code SecretStorage so routine
 * quota refreshes stay instant (zero keyring/PowerShell calls during polling).
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { StoredTokens, TrackedAccount } from '../types';
import { errorMessage, isRecord } from '../shared/helpers';
import {
    deleteKeyringEntry,
    readKeyringEntries,
    writeKeyringEntries,
    writeKeyringEntry,
} from './keyring';
import { createLogger } from '../utils/logger';

const log = createLogger('AccountSync');

export const SHARED_ACCOUNTS_FILE = path.join(os.homedir(), '.gemini', 'ag-switchboard-accounts.json');
export const SYNC_KEYRING_SERVICE = 'ag-switchboard';

export interface SharedAccountEntry {
    id: string;
    email: string;
    name: string;
    addedAt: number;
    /** Epoch ms when this account's OAuth tokens were last written to the shared keyring. */
    tokenUpdatedAt: number;
}

export interface RemovalTombstone {
    /** Epoch ms when the account was explicitly removed. */
    at: number;
    /** Fingerprint of the deleted account's refresh token (prevents resurrection on routine access_token refresh). */
    refreshFp?: string;
}

export interface SharedAccountsManifest {
    version: 1;
    accounts: SharedAccountEntry[];
    /** Lowercase email -> removal tombstone. */
    removed: Record<string, RemovalTombstone>;
}

export interface ReconcileResult {
    accounts: TrackedAccount[];
    tokenTimestamps: Record<string, number>;
    accountsChanged: boolean;
    tokenTsChanged: boolean;
    removedIds: string[];
}

export function keyringAccountKey(email: string): string {
    return crypto.createHash('sha256').update(email.trim().toLowerCase()).digest('hex').slice(0, 32);
}

function emptyManifest(): SharedAccountsManifest {
    return { version: 1, accounts: [], removed: {} };
}

function parseStoredTokens(raw: string | undefined | null): StoredTokens | null {
    if (!raw) return null;
    try {
        const parsed: unknown = JSON.parse(raw);
        if (!isRecord(parsed)) return null;
        if (
            typeof parsed.access_token === 'string'
            && typeof parsed.refresh_token === 'string'
            && parsed.refresh_token.length > 0
        ) {
            return {
                access_token: parsed.access_token,
                refresh_token: parsed.refresh_token,
                expiry_timestamp: typeof parsed.expiry_timestamp === 'number' ? parsed.expiry_timestamp : 0,
            };
        }
    } catch { /* ignore malformed token JSON */ }
    return null;
}

function parseManifestJson(raw: string): SharedAccountsManifest {
    const parsed: unknown = JSON.parse(raw);
    if (!isRecord(parsed)) {
        throw new Error('shared manifest root is not an object');
    }

    const accounts: SharedAccountEntry[] = [];
    if (Array.isArray(parsed.accounts)) {
        for (const item of parsed.accounts) {
            if (!isRecord(item)) continue;
            if (typeof item.email !== 'string' || item.email.length === 0 || typeof item.id !== 'string' || item.id.length === 0) {
                continue;
            }
            const addedAt = typeof item.addedAt === 'number' && Number.isFinite(item.addedAt) ? item.addedAt : 0;
            const tokenUpdatedAt = typeof item.tokenUpdatedAt === 'number' && Number.isFinite(item.tokenUpdatedAt)
                ? item.tokenUpdatedAt
                : addedAt;
            accounts.push({
                id: item.id,
                email: item.email,
                name: typeof item.name === 'string' && item.name.length > 0 ? item.name : item.email,
                addedAt,
                tokenUpdatedAt,
            });
        }
    }

    const removed: Record<string, RemovalTombstone> = {};
    if (isRecord(parsed.removed)) {
        for (const [k, v] of Object.entries(parsed.removed)) {
            const key = k.toLowerCase();
            if (typeof v === 'number' && Number.isFinite(v)) {
                // Backward-compatible with v3.3.4 initial numeric tombstones
                removed[key] = { at: v };
            } else if (isRecord(v) && typeof v.at === 'number' && Number.isFinite(v.at)) {
                removed[key] = typeof v.refreshFp === 'string' && v.refreshFp.length > 0
                    ? { at: v.at, refreshFp: v.refreshFp }
                    : { at: v.at };
            }
        }
    }

    return { version: 1, accounts, removed };
}

function errCode(err: unknown): string | undefined {
    return isRecord(err) && typeof err.code === 'string' ? err.code : undefined;
}

function sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
}

export class SharedAccountStore {
    private lastWrittenRaw: string | null = null;
    private dirWatcher: fs.FSWatcher | null = null;
    private watchTimer: ReturnType<typeof setTimeout> | null = null;
    private fileWatchListener: fs.StatsListener | null = null;
    private disposed = false;

    constructor(
        private readonly manifestPath = SHARED_ACCOUNTS_FILE,
        private readonly keyringService = SYNC_KEYRING_SERVICE,
    ) {}

    /**
     * Read and validate the shared manifest asynchronously.
     * Returns an empty manifest ONLY on ENOENT; transient EBUSY/EPERM/parse
     * errors are retried briefly and then thrown so writers never clobber the
     * shared file with an empty manifest.
     */
    async readManifest(): Promise<SharedAccountsManifest> {
        let lastErr: unknown;
        for (let attempt = 0; attempt < 3; attempt++) {
            try {
                const raw = await fs.promises.readFile(this.manifestPath, 'utf8');
                return parseManifestJson(raw);
            } catch (err: unknown) {
                if (errCode(err) === 'ENOENT') {
                    return emptyManifest();
                }
                lastErr = err;
                if (attempt < 2) await sleep(100);
            }
        }
        throw lastErr;
    }

    private async writeManifest(manifest: SharedAccountsManifest): Promise<void> {
        const dir = path.dirname(this.manifestPath);
        await fs.promises.mkdir(dir, { recursive: true });
        const raw = JSON.stringify(manifest, null, 2);
        const tmp = `${this.manifestPath}.${process.pid}.${Date.now()}.tmp`;
        this.lastWrittenRaw = raw;
        try {
            await fs.promises.writeFile(tmp, raw, { mode: 0o600 });
            await fs.promises.rename(tmp, this.manifestPath);
        } catch {
            await fs.promises.unlink(tmp).catch(() => { /* ignore */ });
            await fs.promises.writeFile(this.manifestPath, raw, { mode: 0o600 });
        }
    }

    /** Removal tombstone for an email, or null if not tombstoned (or unreadable). */
    async getTombstone(email: string): Promise<RemovalTombstone | null> {
        try {
            const manifest = await this.readManifest();
            return manifest.removed[email.trim().toLowerCase()] ?? null;
        } catch (err: unknown) {
            log.warn('getTombstone read failed:', errorMessage(err));
            return null;
        }
    }

    /** Publish one added or refreshed account to the shared keyring + manifest. */
    async pushAccount(account: TrackedAccount, tokens: StoredTokens, tokenUpdatedAt: number): Promise<void> {
        const key = keyringAccountKey(account.email);
        // Write secret to OS keyring BEFORE updating the manifest so another IDE's
        // watcher never observes a manifest entry whose keyring secret is missing.
        await writeKeyringEntry(this.keyringService, key, JSON.stringify(tokens));

        const manifest = await this.readManifest();
        const em = account.email.toLowerCase();
        delete manifest.removed[em];

        const idx = manifest.accounts.findIndex(a => a.email.toLowerCase() === em);
        const entry: SharedAccountEntry = {
            id: idx >= 0 ? manifest.accounts[idx].id : account.id,
            email: account.email,
            name: account.name || account.email,
            addedAt: account.addedAt,
            tokenUpdatedAt,
        };
        if (idx >= 0) {
            manifest.accounts[idx] = entry;
        } else {
            manifest.accounts.push(entry);
        }
        await this.writeManifest(manifest);
        log.info(`pushed account ${account.email} to shared store`);
    }

    /** Remove an account from the shared keyring + record a tombstone in the manifest. */
    async removeAccount(email: string, removedAt = Date.now(), refreshFp?: string): Promise<void> {
        const em = email.toLowerCase();
        await deleteKeyringEntry(this.keyringService, keyringAccountKey(em)).catch((e: unknown) =>
            log.warn(`failed to delete keyring entry for ${email}:`, errorMessage(e)));

        const manifest = await this.readManifest();
        manifest.accounts = manifest.accounts.filter(a => a.email.toLowerCase() !== em);
        manifest.removed[em] = refreshFp ? { at: removedAt, refreshFp } : { at: removedAt };
        await this.writeManifest(manifest);
        log.info(`removed account ${email} from shared store`);
    }

    /**
     * Bidirectional reconciliation between this IDE's local storage and the
     * shared manifest + OS keyring.
     */
    async reconcile(
        localAccounts: readonly TrackedAccount[],
        localTokenTsInput: Record<string, number>,
        readLocalTokens: (email: string) => Promise<string | undefined>,
        writeLocalTokens: (email: string, rawJson: string) => Promise<void>,
        deleteLocalTokens: (email: string) => Promise<void>,
    ): Promise<ReconcileResult> {
        const manifest = await this.readManifest();
        const sharedByEmail = new Map<string, SharedAccountEntry>();
        for (const a of manifest.accounts) {
            sharedByEmail.set(a.email.toLowerCase(), a);
        }

        const localByEmail = new Map<string, TrackedAccount>();
        for (const a of localAccounts) {
            localByEmail.set(a.email.toLowerCase(), a);
        }

        // Batch-read all local secrets upfront instead of awaiting sequentially in the loop.
        const localRawList = await Promise.all(localAccounts.map(a => readLocalTokens(a.email)));

        const nextTokenTs: Record<string, number> = { ...localTokenTsInput };
        let tokenTsChanged = false;
        let localChanged = false;
        const removedIds: string[] = [];
        const localDeleteEmails: string[] = [];
        const toPush: Array<{ email: string; key: string; tokensJson: string; entry: SharedAccountEntry }> = [];
        const toPull: SharedAccountEntry[] = [];

        // 1. Inspect local accounts against shared manifest & tombstones
        const keptLocal: TrackedAccount[] = [];
        for (let i = 0; i < localAccounts.length; i++) {
            const local = localAccounts[i];
            const rawLocal = localRawList[i];
            const em = local.email.toLowerCase();
            const shared = sharedByEmail.get(em);
            const removedAt = manifest.removed[em]?.at ?? 0;

            if (!shared && removedAt > local.addedAt) {
                // Explicitly removed in another IDE after it was added here
                localDeleteEmails.push(local.email);
                removedIds.push(local.id);
                delete nextTokenTs[em];
                tokenTsChanged = true;
                localChanged = true;
                continue;
            }

            if (!shared) {
                // Exists locally, not yet in shared store (initial migration or offline add)
                const parsedLocal = parseStoredTokens(rawLocal);
                if (parsedLocal && rawLocal) {
                    const ts = nextTokenTs[em] || local.addedAt || Date.now();
                    const entry: SharedAccountEntry = {
                        id: local.id,
                        email: local.email,
                        name: local.name || local.email,
                        addedAt: local.addedAt,
                        tokenUpdatedAt: ts,
                    };
                    toPush.push({ email: local.email, key: keyringAccountKey(em), tokensJson: rawLocal, entry });
                    if (nextTokenTs[em] !== ts) {
                        nextTokenTs[em] = ts;
                        tokenTsChanged = true;
                    }
                }
                keptLocal.push(local);
                continue;
            }

            // Exists in both local and shared
            const localTs = nextTokenTs[em] || 0;
            const hasValidLocal = parseStoredTokens(rawLocal) !== null;

            if (!hasValidLocal || shared.tokenUpdatedAt > localTs) {
                toPull.push(shared);
            } else if (localTs > shared.tokenUpdatedAt && rawLocal) {
                const entry: SharedAccountEntry = {
                    ...shared,
                    name: local.name || shared.name,
                    tokenUpdatedAt: localTs,
                };
                toPush.push({ email: local.email, key: keyringAccountKey(em), tokensJson: rawLocal, entry });
            }

            if (shared.name && shared.name !== local.name) {
                keptLocal.push({ ...local, name: shared.name });
                localChanged = true;
            } else {
                keptLocal.push(local);
            }
        }

        // 2. Shared accounts missing locally
        for (const [em, shared] of sharedByEmail) {
            if (!localByEmail.has(em)) {
                toPull.push(shared);
            }
        }

        // 3. Push missing/newer local tokens to shared keyring + manifest
        if (toPush.length > 0) {
            try {
                await writeKeyringEntries(
                    this.keyringService,
                    toPush.map(p => ({ account: p.key, value: p.tokensJson })),
                );
                // Re-read right before writing to preserve concurrent edits from other IDEs
                const fresh = await this.readManifest();
                for (const p of toPush) {
                    const em = p.email.toLowerCase();
                    if ((fresh.removed[em]?.at ?? 0) > p.entry.addedAt) continue;
                    delete fresh.removed[em];
                    const idx = fresh.accounts.findIndex(a => a.email.toLowerCase() === em);
                    if (idx >= 0) {
                        if (p.entry.tokenUpdatedAt >= fresh.accounts[idx].tokenUpdatedAt) {
                            fresh.accounts[idx] = { ...fresh.accounts[idx], ...p.entry, id: fresh.accounts[idx].id };
                        }
                    } else {
                        fresh.accounts.push(p.entry);
                    }
                }
                await this.writeManifest(fresh);
                log.info(`pushed ${toPush.length} local account(s) to shared store`);
            } catch (e: unknown) {
                log.warn('failed to push local accounts to shared store:', errorMessage(e));
            }
        }

        // 4. Pull missing/newer shared tokens from OS keyring into local storage
        const nextAccounts = [...keptLocal];
        if (toPull.length > 0) {
            try {
                const pulled = await readKeyringEntries(
                    this.keyringService,
                    toPull.map(entry => keyringAccountKey(entry.email)),
                );
                const writes: Promise<void>[] = [];
                for (const entry of toPull) {
                    const em = entry.email.toLowerCase();
                    const raw = pulled.get(keyringAccountKey(em));
                    if (!parseStoredTokens(raw) || !raw) {
                        log.warn(`shared keyring entry missing or invalid for ${entry.email}`);
                        continue;
                    }
                    const existingIdx = nextAccounts.findIndex(a => a.email.toLowerCase() === em);
                    // Preserve existing local email casing so SecretStorage lookup key matches account.email.
                    const targetEmail = existingIdx >= 0 ? nextAccounts[existingIdx].email : entry.email;
                    writes.push(writeLocalTokens(targetEmail, raw));
                    if (existingIdx >= 0) {
                        nextAccounts[existingIdx] = {
                            ...nextAccounts[existingIdx],
                            name: entry.name || nextAccounts[existingIdx].name,
                        };
                    } else {
                        nextAccounts.push({
                            id: entry.id,
                            email: entry.email,
                            name: entry.name || entry.email,
                            addedAt: entry.addedAt || Date.now(),
                        });
                    }
                    nextTokenTs[em] = entry.tokenUpdatedAt;
                    tokenTsChanged = true;
                    localChanged = true;
                }
                if (writes.length > 0) {
                    await Promise.all(writes);
                    log.info(`pulled ${writes.length} account(s) from shared store`);
                }
            } catch (e: unknown) {
                log.warn('failed to pull accounts from shared store:', errorMessage(e));
            }
        }

        // 5. Clean up local secrets for tombstoned accounts in parallel
        if (localDeleteEmails.length > 0) {
            await Promise.allSettled(localDeleteEmails.map(email => deleteLocalTokens(email)));
        }

        return {
            accounts: nextAccounts,
            tokenTimestamps: nextTokenTs,
            accountsChanged: localChanged,
            tokenTsChanged,
            removedIds,
        };
    }

    /** Watch the shared manifest for edits from other IDEs/windows. */
    startWatching(onExternalChange: () => void): void {
        this.dispose();
        this.disposed = false;

        const dir = path.dirname(this.manifestPath);
        const base = path.basename(this.manifestPath);
        try { fs.mkdirSync(dir, { recursive: true }); } catch { /* ignore */ }

        const trigger = () => {
            if (this.disposed) return;
            if (this.watchTimer) clearTimeout(this.watchTimer);
            this.watchTimer = setTimeout(() => {
                this.watchTimer = null;
                if (this.disposed) return;
                void fs.promises.readFile(this.manifestPath, 'utf8').then(currentRaw => {
                    if (this.disposed) return;
                    if (this.lastWrittenRaw !== null && currentRaw === this.lastWrittenRaw) {
                        return; // Our own write
                    }
                    onExternalChange();
                }).catch(() => { /* file absent or unreadable */ });
            }, 200);
        };

        try {
            this.dirWatcher = fs.watch(dir, (_event, name) => {
                if (!this.disposed && name && name.toString() === base) trigger();
            });
            this.dirWatcher.on('error', err => {
                log.warn('shared accounts watcher error:', errorMessage(err));
            });
        } catch (e: unknown) {
            log.warn('cannot watch shared accounts directory:', errorMessage(e));
        }
        this.fileWatchListener = (curr, prev) => {
            if (!this.disposed && (curr.mtimeMs !== prev.mtimeMs || curr.size !== prev.size)) trigger();
        };
        fs.watchFile(this.manifestPath, { interval: 2_000 }, this.fileWatchListener);
    }

    dispose(): void {
        this.disposed = true;
        if (this.watchTimer) {
            clearTimeout(this.watchTimer);
            this.watchTimer = null;
        }
        this.dirWatcher?.close();
        this.dirWatcher = null;
        if (this.fileWatchListener) {
            fs.unwatchFile(this.manifestPath, this.fileWatchListener);
            this.fileWatchListener = null;
        }
    }
}
