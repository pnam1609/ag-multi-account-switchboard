/**
 * Antigravity 2.6+ identity.
 *
 * 2.6 replaced the per-window language server binary with an agent hub
 * (`~/.gemini/bin/agy --hub`, one per window). The hubs do not take identity
 * from USS any more. They read a stored OAuth token, from two places:
 *   1. macOS Keychain, service "gemini", account "antigravity" (go-keyring,
 *      value "go-keyring-base64:" + base64(JSON)) — read first
 *   2. ~/.gemini/jetski-standalone-oauth-token — same JSON, fallback
 * Measured on 2026-10-29: USS still named flow.event7 while all three hubs,
 * the keychain item and the file were on erenyk75. Rewriting only the file
 * and restarting a hub brought it back on the keychain's account.
 *
 * A running hub keeps the token it loaded; it does not watch either store.
 *
 * Shape (Go oauth2.Token plus three fields):
 *   { token: { access_token, token_type, refresh_token, expiry: RFC3339, expires_in },
 *     auth_method: "consumer", id_token_email, writer_id }
 * writer_id tags the writer; agy logs "Skipping refreshed token save because
 * stored token changed externally" when it notices someone else's write.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as crypto from 'crypto';
import { readKeyringEntry, writeKeyringEntry } from './keyring';
import { isRecord } from '../shared/helpers';

export const AGY_TOKEN_FILE = path.join(os.homedir(), '.gemini', 'jetski-standalone-oauth-token');
export const AGY_BINARY = path.join(os.homedir(), '.gemini', 'bin', process.platform === 'win32' ? 'agy.exe' : 'agy');

/** Stable for this extension host, so our writes are recognisable as one writer. */
const WRITER_ID = crypto.randomBytes(16).toString('base64url').slice(0, 22);

let _agyMode: boolean | undefined;

/**
 * True when this IDE runs the 2.6 hub architecture — either Antigravity IDE
 * 2.6+ (ships built-in extensions/agy) or VS Code with the google-antigravity
 * extension installed. Older Antigravity builds (<= 2.5) ship
 * extensions/antigravity + USS and stay false even when the standalone agy CLI
 * is installed alongside them.
 */
export function isAgyMode(): boolean {
    if (_agyMode === undefined) {
        let appRoot = '';
        let hasAgyExt = false;
        let hasUss = false;
        try {
            const vsc: unknown = require('vscode');
            if (isRecord(vsc)) {
                if (isRecord(vsc.env) && typeof vsc.env.appRoot === 'string') {
                    appRoot = vsc.env.appRoot;
                }
                if (isRecord(vsc.extensions) && typeof vsc.extensions.getExtension === 'function') {
                    hasAgyExt = Boolean((vsc.extensions.getExtension as (id: string) => unknown)('google.google-antigravity'));
                }
                hasUss = Boolean(vsc.antigravityUnifiedStateSync);
            }
        } catch { /* outside the extension host */ }

        if (hasAgyExt || (appRoot && fs.existsSync(path.join(appRoot, 'extensions', 'agy')))) {
            _agyMode = true;
        } else if (appRoot && (fs.existsSync(path.join(appRoot, 'extensions', 'antigravity')) || hasUss)) {
            _agyMode = false;
        } else {
            _agyMode = fs.existsSync(AGY_TOKEN_FILE) || fs.existsSync(AGY_BINARY);
        }
    }
    return _agyMode;
}

const KEYCHAIN_SERVICE = 'gemini';
const KEYCHAIN_ACCOUNT = 'antigravity';

/**
 * The OS credential store holding the hub's account. agy uses
 * zalando/go-keyring (module path read from the agy binary, 2026-11-06).
 */
export function readKeyringRaw(): Promise<string | null> {
    return readKeyringEntry(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT);
}

/** Write a raw value back, e.g. to restore what readKeyringRaw returned. The secret goes over stdin, never argv. */
export function writeKeyringRaw(value: string): Promise<void> {
    return writeKeyringEntry(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT, value);
}

export async function readKeychainJson(): Promise<Record<string, unknown> | null> {
    const raw = await readKeyringRaw().catch(() => null);
    if (!raw) return null;
    try {
        const parsed: unknown = JSON.parse(raw);
        return isRecord(parsed) ? parsed : null;
    } catch { return null; }
}

export function writeKeychainJson(value: Record<string, unknown>): Promise<void> {
    return writeKeyringRaw(JSON.stringify(value));
}

/** Account the keychain item names — what a restarted hub will come up on. */
export async function readAgyKeychainIdentity(): Promise<string> {
    const v = await readKeychainJson();
    return (v?.id_token_email as string) || '';
}

export function readAgyIdentity(): string {
    try {
        const parsed: unknown = JSON.parse(fs.readFileSync(AGY_TOKEN_FILE, 'utf8'));
        return isRecord(parsed) && typeof parsed.id_token_email === 'string' ? parsed.id_token_email : '';
    } catch { return ''; }
}

/** Async version of readAgyIdentity — avoids synchronous disk I/O in async paths. */
export async function readAgyIdentityAsync(): Promise<string> {
    try {
        const raw = await fs.promises.readFile(AGY_TOKEN_FILE, 'utf8');
        const parsed: unknown = JSON.parse(raw);
        return isRecord(parsed) && typeof parsed.id_token_email === 'string' ? parsed.id_token_email : '';
    } catch { return ''; }
}

export interface AgyStoredSession {
    /** May be empty when Antigravity's native Windows login omits id_token_email from the credential store. */
    email: string;
    accessToken: string;
    refreshToken: string;
    expiryTimestamp: number;
    /** Best-effort timestamp (epoch ms) when this session was written, or 0 if unknown. */
    updatedAt: number;
}

/**
 * Read the currently signed-in Antigravity 2.6+ OAuth session from the OS
 * credential store (what hubs read first) with fallback to AGY_TOKEN_FILE.
 * Returns null if absent or missing a refresh token.
 */
export async function readAgyStoredSession(): Promise<AgyStoredSession | null> {
    let fileDoc: Record<string, unknown> | null = null;
    let fileMtime = 0;
    try {
        const [stat, raw] = await Promise.all([
            fs.promises.stat(AGY_TOKEN_FILE),
            fs.promises.readFile(AGY_TOKEN_FILE, 'utf8'),
        ]);
        fileMtime = stat.mtimeMs;
        const parsed: unknown = JSON.parse(raw);
        fileDoc = isRecord(parsed) ? parsed : null;
    } catch { /* absent or unreadable */ }

    const keychainDoc = await readKeychainJson();
    const doc = (keychainDoc && isRecord(keychainDoc.token)) ? keychainDoc : fileDoc;
    if (!doc) return null;

    const rawEmail = typeof doc.id_token_email === 'string' ? doc.id_token_email.trim() : '';
    const email = rawEmail.includes('@') ? rawEmail : '';
    const tok = isRecord(doc.token) ? doc.token : null;
    const accessToken = typeof tok?.access_token === 'string' ? tok.access_token : '';
    const refreshToken = typeof tok?.refresh_token === 'string' ? tok.refresh_token : '';
    if (!refreshToken) return null;

    let expiryTimestamp = 0;
    if (typeof tok?.expiry === 'string') {
        const parsed = Date.parse(tok.expiry);
        if (!Number.isNaN(parsed)) expiryTimestamp = Math.floor(parsed / 1000);
    }
    if (!expiryTimestamp && typeof tok?.expires_in === 'number') {
        expiryTimestamp = Math.floor(Date.now() / 1000) + Math.max(0, Math.floor(tok.expires_in));
    }

    const fileEmail = typeof fileDoc?.id_token_email === 'string' ? fileDoc.id_token_email.trim().toLowerCase() : '';
    let updatedAt = 0;
    if (fileMtime > 0 && email && fileEmail === email.toLowerCase()) {
        updatedAt = fileMtime;
    } else if (expiryTimestamp > 0) {
        // Approximate issue time (~1h before expiry) when keychain differs from file or file is absent.
        updatedAt = Math.max(0, (expiryTimestamp - 3600) * 1000);
    }

    return { email, accessToken, refreshToken, expiryTimestamp, updatedAt };
}

/** RFC3339 with the local offset, the way Go's time.Time marshals. */
function rfc3339Local(ms: number): string {
    const d = new Date(ms);
    const off = -d.getTimezoneOffset();
    const sign = off >= 0 ? '+' : '-';
    const pad = (n: number, w = 2) => String(Math.abs(n)).padStart(w, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`
        + `${sign}${pad(Math.trunc(off / 60))}:${pad(off % 60)}`;
}

/**
 * Point the stored identity at a different account: keychain item and file.
 * Fields we do not know about are kept. The file is written to a temp file
 * and renamed so a hub reading mid-write never sees a half file. Running hubs
 * only pick this up when they restart.
 */
export async function writeAgyToken(opts: {
    email: string; accessToken: string; refreshToken: string; expiryTimestamp: number;
}): Promise<void> {
    let prior: Record<string, unknown> = (await readKeychainJson()) ?? {};
    if (Object.keys(prior).length === 0) {
        try { prior = JSON.parse(fs.readFileSync(AGY_TOKEN_FILE, 'utf8')); } catch { /* first write */ }
    }
    const priorToken = (prior.token && typeof prior.token === 'object') ? prior.token as Record<string, unknown> : {};

    const expiresIn = Math.max(0, opts.expiryTimestamp - Math.floor(Date.now() / 1000));
    const next = {
        ...prior,
        token: {
            ...priorToken,
            access_token: opts.accessToken,
            token_type: 'Bearer',
            refresh_token: opts.refreshToken,
            expiry: rfc3339Local(opts.expiryTimestamp * 1000),
            expires_in: expiresIn,
        },
        auth_method: (prior.auth_method as string) || 'consumer',
        id_token_email: opts.email,
        writer_id: WRITER_ID,
    };

    // Keychain first: it is what a hub reads first.
    await writeKeychainJson(next);

    const tmp = `${AGY_TOKEN_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(next), { mode: 0o600 });
    fs.renameSync(tmp, AGY_TOKEN_FILE);
}

export interface AgyStoreSnapshot { keyring: string | null; file: string | null }

/** Both stores as they are now, to put back if a switch must be undone. */
export async function snapshotAgyStore(): Promise<AgyStoreSnapshot> {
    let file: string | null = null;
    try { file = fs.readFileSync(AGY_TOKEN_FILE, 'utf8'); } catch { /* none yet */ }
    return { keyring: await readKeyringRaw().catch(() => null), file };
}

export async function restoreAgyStore(snap: AgyStoreSnapshot): Promise<void> {
    if (snap.keyring !== null) await writeKeyringRaw(snap.keyring);
    if (snap.file !== null) {
        const tmp = `${AGY_TOKEN_FILE}.${process.pid}.tmp`;
        fs.writeFileSync(tmp, snap.file, { mode: 0o600 });
        fs.renameSync(tmp, AGY_TOKEN_FILE);
    }
}
