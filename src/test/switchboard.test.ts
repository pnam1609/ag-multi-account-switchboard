/**
 * Unit tests for cross-IDE account sync, native login auto-capture,
 * concurrent switch safety, card builder, and HTML escaping.
 *
 * Run via: npm test (uses Node's built-in node:test runner).
 */

import { test } from 'node:test';
import * as assert from 'node:assert/strict';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import Module = require('module');

// Provide a minimal vscode mock before loading extension modules outside VS Code.
interface MockVscode {
    env: { appRoot: string };
    extensions: { getExtension: (id: string) => unknown };
    workspace: { getConfiguration: () => { get: <T>(_k: string, d?: T) => T | undefined } };
    window: {
        createOutputChannel: () => { appendLine: () => void; dispose: () => void };
        showInformationMessage: () => void;
        showWarningMessage: () => Promise<string | undefined>;
        showErrorMessage: () => void;
    };
    EventEmitter: new <T>() => {
        event: (listener: (e: T) => void) => { dispose(): void };
        fire: (e: T) => void;
        dispose: () => void;
    };
}

const mockVscode: MockVscode = {
    env: { appRoot: 'C:\\nonexistent-vscode\\resources\\app' },
    extensions: { getExtension: id => (id === 'google.google-antigravity' ? { id } : undefined) },
    workspace: { getConfiguration: () => ({ get: <T>(_k: string, d?: T) => d }) },
    window: {
        createOutputChannel: () => ({ appendLine: () => undefined, dispose: () => undefined }),
        showInformationMessage: () => undefined,
        showWarningMessage: async () => undefined,
        showErrorMessage: () => undefined,
    },
    EventEmitter: class<T> {
        private listeners = new Set<(e: T) => void>();
        event = (listener: (e: T) => void) => {
            this.listeners.add(listener);
            return { dispose: () => { this.listeners.delete(listener); } };
        };
        fire = (e: T) => { for (const fn of this.listeners) fn(e); };
        dispose = () => { this.listeners.clear(); };
    },
};

const origLoad = (Module as unknown as { _load: (...args: unknown[]) => unknown })._load;
(Module as unknown as { _load: (...args: unknown[]) => unknown })._load = function (req: unknown, ...rest: unknown[]) {
    if (req === 'vscode') return mockVscode;
    return origLoad.call(this, req, ...rest);
};

import { escHtml, getNonce, isRecord } from '../shared/helpers';
import { buildAccountCards } from '../managers/accountCardBuilder';
import { SharedAccountStore, keyringAccountKey } from '../services/accountSync';
import { deleteKeyringEntry } from '../services/keyring';
import * as agyAuth from '../services/agyAuth';
import { AccountManager } from '../managers/accountManager';
import { TrackedAccount } from '../types';

test('helpers: escHtml escapes HTML text and attribute quotes, getNonce produces unique hex', () => {
    assert.equal(
        escHtml(`<img src="x" onerror='alert(1)'> & ok`),
        '&lt;img src=&quot;x&quot; onerror=&#39;alert(1)&#39;&gt; &amp; ok',
    );
    assert.equal(isRecord({ a: 1 }), true);
    assert.equal(isRecord(null), false);
    assert.equal(isRecord([]), false);
    assert.equal(isRecord('str'), false);

    const n1 = getNonce();
    const n2 = getNonce();
    assert.equal(n1.length, 32);
    assert.notEqual(n1, n2);
});

test('accountCardBuilder: isUntracked uses authoritative trackedEmails set even before remote quota arrives', () => {
    const localData = {
        userStatus: {
            email: 'Alice@Example.com',
            cascadeModelConfigData: { clientModelConfigs: [] },
        },
    };

    const untracked = buildAccountCards(localData, [], 'Alice@Example.com', false, [], 0, '', new Set());
    assert.equal(untracked.length, 1);
    assert.equal(untracked[0].isUntracked, true);

    const trackedBeforeQuota = buildAccountCards(
        localData,
        [], // remote trackedQuotas not fetched yet
        'Alice@Example.com',
        false,
        [],
        0,
        '',
        new Set(['alice@example.com']),
    );
    assert.equal(trackedBeforeQuota.length, 1);
    assert.equal(trackedBeforeQuota[0].isUntracked, false);
});

test('SharedAccountStore: non-ENOENT corrupt manifest throws instead of returning empty', async () => {
    const badFile = path.join(os.tmpdir(), `ag-corrupt-${process.pid}-${Date.now()}.json`);
    await fs.promises.writeFile(badFile, '{broken-json', 'utf8');
    const store = new SharedAccountStore(badFile, `ag-test-corrupt-${process.pid}`);
    try {
        await assert.rejects(() => store.readManifest());
    } finally {
        store.dispose();
        await fs.promises.unlink(badFile).catch(() => undefined);
    }
});

test('SharedAccountStore: cross-IDE reconcile, email casing, and structured tombstones', async () => {
    const svc = `ag-test-sync-${process.pid}-${Date.now()}`;
    const manifestPath = path.join(os.tmpdir(), `ag-sync-unit-${process.pid}-${Date.now()}.json`);
    const storeA = new SharedAccountStore(manifestPath, svc);
    const storeB = new SharedAccountStore(manifestPath, svc);

    const ideA = {
        accounts: [
            { id: 'a1', email: 'Alice@Example.com', name: 'Alice', addedAt: 1000 },
            { id: 'a2', email: 'bob@example.com', name: 'Bob', addedAt: 1000 },
        ] as TrackedAccount[],
        secrets: new Map<string, string>([
            ['Alice@Example.com', JSON.stringify({ access_token: 'at-a', refresh_token: '1//ref-a', expiry_timestamp: 9999999999 })],
            ['bob@example.com', JSON.stringify({ access_token: 'at-b', refresh_token: '1//ref-b', expiry_timestamp: 9999999999 })],
        ]),
        ts: {} as Record<string, number>,
    };
    const ideB = {
        accounts: [
            { id: 'b1', email: 'alice@example.com', name: 'Alice', addedAt: 1000 },
        ] as TrackedAccount[],
        secrets: new Map<string, string>([
            ['alice@example.com', JSON.stringify({ access_token: 'at-a-old', refresh_token: '1//ref-a-old', expiry_timestamp: 1 })],
        ]),
        ts: {} as Record<string, number>,
    };

    const runSync = async (store: SharedAccountStore, ide: typeof ideA) => {
        const res = await store.reconcile(
            [...ide.accounts],
            ide.ts,
            async e => ide.secrets.get(e),
            async (e, v) => { ide.secrets.set(e, v); },
            async e => { ide.secrets.delete(e); },
        );
        if (res.tokenTsChanged) ide.ts = res.tokenTimestamps;
        if (res.accountsChanged) ide.accounts = res.accounts;
        return res;
    };

    try {
        await runSync(storeA, ideA);
        const rB = await runSync(storeB, ideB);
        assert.equal(rB.accountsChanged, true);
        assert.equal(ideB.accounts.length, 2);
        // Existing local email casing ('alice@example.com') must be preserved for SecretStorage writes
        assert.equal(JSON.parse(ideB.secrets.get('alice@example.com')!).refresh_token, '1//ref-a');
        assert.equal(JSON.parse(ideB.secrets.get('bob@example.com')!).refresh_token, '1//ref-b');

        // Idempotent second run
        const rB2 = await runSync(storeB, ideB);
        assert.equal(rB2.accountsChanged, false);
        assert.equal(rB2.tokenTsChanged, false);

        // Structured tombstone removes Bob from IDE B
        await storeA.removeAccount('bob@example.com', 2000, 'fp-bob-1');
        const tomb = await storeB.getTombstone('bob@example.com');
        assert.deepEqual(tomb, { at: 2000, refreshFp: 'fp-bob-1' });
        const rB3 = await runSync(storeB, ideB);
        assert.equal(rB3.accountsChanged, true);
        assert.equal(ideB.accounts.length, 1);
        assert.equal(ideB.secrets.has('bob@example.com'), false);
    } finally {
        storeA.dispose();
        storeB.dispose();
        await deleteKeyringEntry(svc, keyringAccountKey('alice@example.com')).catch(() => undefined);
        await deleteKeyringEntry(svc, keyringAccountKey('bob@example.com')).catch(() => undefined);
        await fs.promises.unlink(manifestPath).catch(() => undefined);
    }
});

test('AccountManager: auto-capture respects refreshFp tombstone on ~1h refresh and captures true re-login', async () => {
    const svc = `ag-test-cap-${process.pid}-${Date.now()}`;
    const manifestPath = path.join(os.tmpdir(), `ag-cap-unit-${process.pid}-${Date.now()}.json`);
    const origReadSession = agyAuth.readAgyStoredSession;
    const origReadId = agyAuth.readAgyIdentity;

    let mockSession: agyAuth.AgyStoredSession | null = {
        email: 'native@example.com',
        accessToken: 'at-1',
        refreshToken: '1//ref-original',
        expiryTimestamp: Math.floor(Date.now() / 1000) + 3600,
        updatedAt: 5000,
    };

    // Patch exported module getters for this test
    const agyMod = require('../services/agyAuth') as Record<string, unknown>;
    agyMod.readAgyStoredSession = async () => mockSession;
    agyMod.readAgyIdentity = () => mockSession?.email ?? '';

    const gState = new Map<string, unknown>();
    const secrets = new Map<string, string>();
    const ctx = {
        globalState: {
            get: <T>(k: string, d?: T) => (gState.has(k) ? gState.get(k) as T : d),
            update: async (k: string, v: unknown) => { gState.set(k, v); },
        },
        secrets: {
            get: async (k: string) => secrets.get(k),
            store: async (k: string, v: string) => { secrets.set(k, v); },
            delete: async (k: string) => { secrets.delete(k); },
        },
    };

    const mgr = new AccountManager(ctx as unknown as import('vscode').ExtensionContext);
    const mgrAny = mgr as unknown as {
        sharedStore: SharedAccountStore;
        authService: {
            fetchUserInfo: (t: string) => Promise<{ email: string; name: string }>;
            refreshAccessToken: (rt: string) => Promise<{ access_token: string; refresh_token?: string; expires_in: number }>;
        };
    };
    mgrAny.sharedStore = new SharedAccountStore(manifestPath, svc);
    let refreshCalls = 0;
    mgrAny.authService.fetchUserInfo = async () => ({ email: 'native@example.com', name: 'Native User' });
    mgrAny.authService.refreshAccessToken = async rt => {
        refreshCalls++;
        return { access_token: 'fresh-at', refresh_token: rt, expires_in: 3600 };
    };

    try {
        // 1. Auto-capture native login
        assert.equal(await mgr.captureActiveAgyAccount({ forceKeychain: true }), true);
        assert.equal(mgr.hasAccount('native@example.com'), true);

        // 2. Explicit removal records refreshFp tombstone
        await mgr.removeAccount(mgr.getAccounts()[0].id);
        assert.equal(mgr.hasAccount('native@example.com'), false);

        // 3. Simulated ~1h agy access_token refresh (newer mtime, SAME refreshToken) MUST NOT resurrect!
        mockSession = {
            ...mockSession!,
            accessToken: 'at-refreshed-by-agy',
            updatedAt: Date.now() + 3_600_000,
        };
        assert.equal(await mgr.captureActiveAgyAccount({ forceKeychain: true }), false);
        assert.equal(mgr.hasAccount('native@example.com'), false);

        // 4. Genuine native re-login (NEW refreshToken from Google OAuth) DOES capture!
        mockSession = {
            ...mockSession!,
            accessToken: 'at-new-login',
            refreshToken: '1//ref-brand-new-login',
            updatedAt: Date.now() + 3_700_000,
        };
        assert.equal(await mgr.captureActiveAgyAccount({ forceKeychain: true }), true);
        assert.equal(mgr.hasAccount('native@example.com'), true);

        // 5. Native Windows login omitting id_token_email (email === '') resolves email from fetchUserInfo!
        await mgr.removeAccount(mgr.getAccounts()[0].id);
        mockSession = {
            email: '', // Antigravity native login on Windows omits id_token_email in Credential Manager
            accessToken: 'at-no-email-field',
            refreshToken: '1//ref-no-email-field',
            expiryTimestamp: Math.floor(Date.now() / 1000) + 3600,
            updatedAt: Date.now() + 3_900_000,
        };
        assert.equal(await mgr.captureActiveAgyAccount({ forceKeychain: true }), true);
        assert.equal(mgr.hasAccount('native@example.com'), true);

        // 6. Verify no redundant double refresh when fetchUserInfo fails after an expired-token refresh
        await mgr.removeAccount(mgr.getAccounts()[0].id);
        refreshCalls = 0;
        mockSession = {
            email: 'native@example.com',
            accessToken: '', // forces initial refresh
            refreshToken: '1//ref-third-login',
            expiryTimestamp: 0,
            updatedAt: Date.now() + 4_000_000,
        };
        mgrAny.authService.fetchUserInfo = async () => { throw new Error('HTTP 500'); };
        assert.equal(await mgr.captureActiveAgyAccount({ forceKeychain: true }), false);
        assert.equal(refreshCalls, 1, 'must not refresh twice after already refreshing once');
    } finally {
        mgr.dispose();
        agyMod.readAgyStoredSession = origReadSession;
        agyMod.readAgyIdentity = origReadId;
        await deleteKeyringEntry(svc, keyringAccountKey('native@example.com')).catch(() => undefined);
        await fs.promises.unlink(manifestPath).catch(() => undefined);
    }
});

test('AccountManager: runExclusive serializes syncWithSharedStore and removeAccount without resurrecting deleted account', async () => {
    const svc = `ag-test-mutex-${process.pid}-${Date.now()}`;
    const manifestPath = path.join(os.tmpdir(), `ag-mutex-${process.pid}-${Date.now()}.json`);
    const gState = new Map<string, unknown>([
        ['ag.trackedAccounts', [
            { id: '1', email: 'keep@example.com', name: 'Keep', addedAt: 1000 },
            { id: '2', email: 'drop@example.com', name: 'Drop', addedAt: 1000 },
        ]],
    ]);
    const secrets = new Map<string, string>([
        ['ag.account.keep@example.com', JSON.stringify({ access_token: 'ak', refresh_token: '1//rk', expiry_timestamp: 9999999999 })],
        ['ag.account.drop@example.com', JSON.stringify({ access_token: 'ad', refresh_token: '1//rd', expiry_timestamp: 9999999999 })],
    ]);
    const ctx = {
        globalState: {
            get: <T>(k: string, d?: T) => (gState.has(k) ? gState.get(k) as T : d),
            update: async (k: string, v: unknown) => { gState.set(k, v); },
        },
        secrets: {
            get: async (k: string) => secrets.get(k),
            store: async (k: string, v: string) => { secrets.set(k, v); },
            delete: async (k: string) => { secrets.delete(k); },
        },
    };

    const mgr = new AccountManager(ctx as unknown as import('vscode').ExtensionContext);
    const mgrAny = mgr as unknown as {
        accounts: TrackedAccount[];
        sharedStore: SharedAccountStore;
    };
    mgrAny.accounts = gState.get('ag.trackedAccounts') as TrackedAccount[];
    mgrAny.sharedStore = new SharedAccountStore(manifestPath, svc);

    try {
        // Fire sync and remove concurrently — mutex must serialize them so 'drop' stays removed.
        await Promise.all([
            mgr.syncWithSharedStore(),
            mgr.removeAccount('2'),
        ]);
        assert.equal(mgr.hasAccount('keep@example.com'), true);
        assert.equal(mgr.hasAccount('drop@example.com'), false);
        assert.equal(mgr.getAccounts().length, 1);
    } finally {
        mgr.dispose();
        await deleteKeyringEntry(svc, keyringAccountKey('keep@example.com')).catch(() => undefined);
        await deleteKeyringEntry(svc, keyringAccountKey('drop@example.com')).catch(() => undefined);
        await fs.promises.unlink(manifestPath).catch(() => undefined);
    }
});

test('AccountSwitchService: superseded verifyHubAdoption aborts cleanly without rollback', async () => {
    const agyHub = require('../services/agyHub') as Record<string, unknown>;
    const origFindOwnHub = agyHub.findOwnHub;
    const origHubCall = agyHub.hubCall;
    const origHubIdentity = agyHub.hubIdentity;

    const { AccountSwitchService } = require('../services/accountSwitch') as typeof import('../services/accountSwitch');
    const { GoogleAuthService } = require('../services/googleAuth') as typeof import('../services/googleAuth');

    const svc = new AccountSwitchService({} as unknown as import('vscode').ExtensionContext, new GoogleAuthService());
    const svcInternal = svc as unknown as {
        switchGeneration: number;
        verifyHubAdoption: (
            email: string,
            target: string,
            generation: number,
            start: number,
            before: unknown[],
            probe: () => Promise<unknown[]>,
        ) => Promise<{ status: string }>;
    };

    agyHub.findOwnHub = async () => ({ pid: '111', port: 12345, csrf: 'abc' });
    agyHub.hubCall = async () => '{}';
    agyHub.hubIdentity = async () => {
        // Simulate a newer switch superseding generation 1 during GetAuthStatus polling
        svcInternal.switchGeneration = 2;
        return 'other@example.com';
    };

    try {
        svcInternal.switchGeneration = 1;
        const outcome = await svcInternal.verifyHubAdoption(
            'target@example.com',
            'target@example.com',
            1,
            Date.now(),
            [],
            async () => [],
        );
        assert.equal(outcome.status, 'superseded');
    } finally {
        svc.dispose();
        agyHub.findOwnHub = origFindOwnHub;
        agyHub.hubCall = origHubCall;
        agyHub.hubIdentity = origHubIdentity;
    }
});
