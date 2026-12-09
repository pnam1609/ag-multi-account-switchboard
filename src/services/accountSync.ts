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
 *       deletion tombstones (removed[emailLower] = timestamp).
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

export interface SharedAccountsManifest {
    version: 1;
    accounts: SharedAccountEntry[];
    /** Lowercase email -> epoch ms when the account was explicitly removed. */
    removed: Record<string, number>;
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
        const parsed = JSON.parse(raw) as Partial<StoredTokens>;
        if (typeof parsed.access_token === 'string' && typeof parsed.refresh_token === 'string' && parsed.refresh_token.length > 0) {
            return {
                access_token: parsed.access_token,
                refresh_token: parsed.refresh_token,
                expiry_timestamp: typeof parsed.expiry_timestamp === 'number' ? parsed.expiry_timestamp : 0,
            };
        }
    } catch { /* ignore malformed token JSON */ }
    return null;
}

export class SharedAccountStore {
    private lastWrittenRaw: string | null = null;
    private dirWatcher: fs.FSWatcher | null = null;
    private watchTimer: ReturnType<typeof setTimeout> | null = null;
    private watchingFile = false;

    constructor(
        private readonly manifestPath = SHARED_ACCOUNTS_FILE,
        private readonly keyringService = SYNC_KEYRING_SERVICE,
    ) {}

    readManifest(): SharedAccountsManifest {
        try {
            const raw = fs.readFileSync(this.manifestPath, 'utf8');
            const parsed = JSON.parse(raw) as Partial<SharedAccountsManifest>;
            const accounts: SharedAccountEntry[] = Array.isArray(parsed.accounts)
                ? parsed.accounts.filter((a): a is SharedAccountEntry =>
                    !!a && typeof a.email === 'string' && a.email.length > 0 && typeof a.id === 'string')
                    .map(a => ({
                        id: a.id,
                        email: a.email,
                        name: typeof a.name === 'string' ? a.name : a.email,
                        addedAt: typeof a.addedAt === 'number' ? a.addedAt : 0,
                        tokenUpdatedAt: typeof a.tokenUpdatedAt === 'number' ? a.tokenUpdatedAt : (typeof a.addedAt === 'number' ? a.addedAt : 0),
                    }))
                : [];
            const removed: Record<string, number> = {};
            if (parsed.removed && typeof parsed.removed === 'object') {
                for (const [k, v] of Object.entries(parsed.removed)) {
                    if (typeof v === 'number' && Number.isFinite(v)) {
                        removed[k.toLowerCase()] = v;
                    }
                }
            }
            return { version: 1, accounts, removed };
        } catch {
            return emptyManifest();
        }
    }

    private writeManifest(manifest: SharedAccountsManifest): void {
        const dir = path.dirname(this.manifestPath);
        fs.mkdirSync(dir, { recursive: true });
        const raw = JSON.stringify(manifest, null, 2);
        const tmp = `${this.manifestPath}.${process.pid}.${Date.now()}.tmp`;
        this.lastWrittenRaw = raw;
        try {
            fs.writeFileSync(tmp, raw, { mode: 0o600 });
            fs.renameSync(tmp, this.manifestPath);
        } catch {
            try { fs.unlinkSync(tmp); } catch { /* ignore */ }
            fs.writeFileSync(this.manifestPath, raw, { mode: 0o600 });
        }
    }

    /** Timestamp when an email was explicitly removed, or 0 if not tombstoned. */
    getRemovedAt(email: string): number {
        return this.readManifest().removed[email.trim().toLowerCase()] || 0;
    }

    /** Publish one added or refreshed account to the shared keyring + manifest. */
    async pushAccount(account: TrackedAccount, tokens: StoredTokens, tokenUpdatedAt: number): Promise<void> {
        const key = keyringAccountKey(account.email);
        // Write secret to OS keyring BEFORE updating the manifest so another IDE's
        // watcher never observes a manifest entry whose keyring secret is missing.
        await writeKeyringEntry(this.keyringService, key, JSON.stringify(tokens));

        const manifest = this.readManifest();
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
        this.writeManifest(manifest);
        log.info(`pushed account ${account.email} to shared store`);
    }

    /** Remove an account from the shared keyring + record a tombstone in the manifest. */
    async removeAccount(email: string, removedAt = Date.now()): Promise<void> {
        const em = email.toLowerCase();
        await deleteKeyringEntry(this.keyringService, keyringAccountKey(em)).catch(e =>
            log.warn(`failed to delete keyring entry for ${email}:`, (e as Error)?.message));

        const manifest = this.readManifest();
        manifest.accounts = manifest.accounts.filter(a => a.email.toLowerCase() !== em);
        manifest.removed[em] = removedAt;
        this.writeManifest(manifest);
        log.info(`removed account ${email} from shared store`);
    }

    /**
     * Bidirectional reconciliation between this IDE's local storage and the
     * shared manifest + OS keyring.
     */
    async reconcile(
        localAccounts: TrackedAccount[],
        localTokenTsInput: Record<string, number>,
        readLocalTokens: (email: string) => Promise<string | undefined>,
        writeLocalTokens: (email: string, rawJson: string) => Promise<void>,
        deleteLocalTokens: (email: string) => Promise<void>,
    ): Promise<ReconcileResult> {
        const manifest = this.readManifest();
        const sharedByEmail = new Map<string, SharedAccountEntry>();
        for (const a of manifest.accounts) {
            sharedByEmail.set(a.email.toLowerCase(), a);
        }

        const localByEmail = new Map<string, TrackedAccount>();
        for (const a of localAccounts) {
            localByEmail.set(a.email.toLowerCase(), a);
        }

        const nextTokenTs: Record<string, number> = { ...localTokenTsInput };
        let tokenTsChanged = false;
        let localChanged = false;
        const removedIds: string[] = [];
        const localDeleteEmails: string[] = [];
        const toPush: Array<{ email: string; key: string; tokensJson: string; entry: SharedAccountEntry }> = [];
        const toPull: SharedAccountEntry[] = [];

        // 1. Inspect local accounts against shared manifest & tombstones
        const keptLocal: TrackedAccount[] = [];
        for (const local of localAccounts) {
            const em = local.email.toLowerCase();
            const shared = sharedByEmail.get(em);
            const removedAt = manifest.removed[em] || 0;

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
                const rawLocal = await readLocalTokens(local.email);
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
            const rawLocal = await readLocalTokens(local.email);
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
                const fresh = this.readManifest();
                for (const p of toPush) {
                    const em = p.email.toLowerCase();
                    if ((fresh.removed[em] || 0) > p.entry.addedAt) continue;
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
                this.writeManifest(fresh);
                log.info(`pushed ${toPush.length} local account(s) to shared store`);
            } catch (e) {
                log.warn('failed to push local accounts to shared store:', (e as Error)?.message);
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
                let pulledCount = 0;
                for (const entry of toPull) {
                    const em = entry.email.toLowerCase();
                    const raw = pulled.get(keyringAccountKey(em));
                    if (!parseStoredTokens(raw) || !raw) {
                        log.warn(`shared keyring entry missing or invalid for ${entry.email}`);
                        continue;
                    }
                    await writeLocalTokens(entry.email, raw);
                    const existingIdx = nextAccounts.findIndex(a => a.email.toLowerCase() === em);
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
                    pulledCount++;
                }
                if (pulledCount > 0) {
                    log.info(`pulled ${pulledCount} account(s) from shared store`);
                }
            } catch (e) {
                log.warn('failed to pull accounts from shared store:', (e as Error)?.message);
            }
        }

        // 5. Clean up local secrets for tombstoned accounts
        for (const email of localDeleteEmails) {
            await deleteLocalTokens(email).catch(() => { /* best-effort */ });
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
        const dir = path.dirname(this.manifestPath);
        const base = path.basename(this.manifestPath);
        try { fs.mkdirSync(dir, { recursive: true }); } catch { /* ignore */ }

        const trigger = () => {
            if (this.watchTimer) clearTimeout(this.watchTimer);
            this.watchTimer = setTimeout(() => {
                this.watchTimer = null;
                try {
                    const currentRaw = fs.readFileSync(this.manifestPath, 'utf8');
                    if (this.lastWrittenRaw !== null && currentRaw === this.lastWrittenRaw) {
                        return; // Our own write
                    }
                } catch {
                    return; // File absent
                }
                onExternalChange();
            }, 200);
        };

        try {
            this.dirWatcher = fs.watch(dir, (_event, name) => {
                if (name && name.toString() === base) trigger();
            });
        } catch (e) {
            log.warn('cannot watch shared accounts directory:', (e as Error)?.message);
        }
        fs.watchFile(this.manifestPath, { interval: 2_000 }, (curr, prev) => {
            if (curr.mtimeMs !== prev.mtimeMs || curr.size !== prev.size) trigger();
        });
        this.watchingFile = true;
    }

    dispose(): void {
        if (this.watchTimer) {
            clearTimeout(this.watchTimer);
            this.watchTimer = null;
        }
        this.dirWatcher?.close();
        this.dirWatcher = null;
        if (this.watchingFile) {
            fs.unwatchFile(this.manifestPath);
            this.watchingFile = false;
        }
    }
}
