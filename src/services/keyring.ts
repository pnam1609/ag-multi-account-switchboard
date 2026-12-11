/**
 * Cross-platform OS credential store (keyring) helpers.
 *
 * Layout per platform (matches zalando/go-keyring):
 *   macOS    Keychain generic password (service, account);
 *            value "go-keyring-base64:" + base64(UTF-8)
 *   Windows  Credential Manager generic credential "<service>:<account>",
 *            user "<account>"; blob = UTF-8 bytes
 *   Linux    Secret Service item with attributes service=<service>,
 *            username=<account>; secret = UTF-8 string
 *
 * Secrets always travel over stdin (never argv).
 */

import * as path from 'path';
import { ChildProcess, spawn } from 'child_process';
import { errorMessage, isRecord } from '../shared/helpers';
import { createLogger } from '../utils/logger';

const log = createLogger('Keyring');

const KEYRING_PREFIX = 'go-keyring-base64:';
const SAFE_ID_RE = /^[\w.:@-]+$/;

const activeChildren = new Set<ChildProcess>();

/** Terminate any in-flight keyring helper subprocesses on extension deactivate. */
export function disposeKeyringProcesses(): void {
    for (const child of activeChildren) {
        try { child.kill(); } catch { /* already exited */ }
    }
    activeChildren.clear();
}

function assertSafeId(label: string, value: string): void {
    if (!SAFE_ID_RE.test(value)) {
        throw new Error(`unsafe keyring ${label}: ${value}`);
    }
}

/** CredReadW / CredWriteW / CredDeleteW via advapi32.dll (generic, persist local machine). */
const WIN_CRED_TYPE = `Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices;
public static class AgCred {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  struct CREDENTIAL { public int Flags; public int Type; public string TargetName; public string Comment;
    public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten; public int CredentialBlobSize;
    public IntPtr CredentialBlob; public int Persist; public int AttributeCount; public IntPtr Attributes;
    public string TargetAlias; public string UserName; }
  [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern bool CredRead(string target, int type, int flags, out IntPtr cred);
  [DllImport("advapi32.dll", EntryPoint = "CredWriteW", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern bool CredWrite(ref CREDENTIAL cred, int flags);
  [DllImport("advapi32.dll", EntryPoint = "CredDeleteW", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern bool CredDelete(string target, int type, int flags);
  [DllImport("advapi32.dll")] static extern void CredFree(IntPtr p);
  public static string Read(string target) {
    IntPtr p; if (!CredRead(target, 1, 0, out p)) return null;
    try { var c = (CREDENTIAL)Marshal.PtrToStructure(p, typeof(CREDENTIAL));
      var b = new byte[c.CredentialBlobSize]; Marshal.Copy(c.CredentialBlob, b, 0, b.Length);
      return Convert.ToBase64String(b); } finally { CredFree(p); } }
  public static void Write(string target, string user, byte[] blob) {
    var c = new CREDENTIAL(); c.Type = 1; c.TargetName = target; c.UserName = user; c.Persist = 2;
    c.CredentialBlobSize = blob.Length; c.CredentialBlob = Marshal.AllocHGlobal(blob.Length);
    try { Marshal.Copy(blob, 0, c.CredentialBlob, blob.Length);
      if (!CredWrite(ref c, 0)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()); }
    finally { Marshal.FreeHGlobal(c.CredentialBlob); } }
  public static void Delete(string target) { CredDelete(target, 1, 0); }
}
"@`;

function run(cmd: string, args: string[], stdin?: string, strict = false, stderrIsError = true): Promise<string | null> {
    return new Promise((resolve, reject) => {
        const p = spawn(cmd, args, { windowsHide: true });
        activeChildren.add(p);
        let stdout = '', stderr = '';
        let settled = false;
        const finish = (fn: () => void) => {
            if (settled) return;
            settled = true;
            activeChildren.delete(p);
            clearTimeout(timer);
            fn();
        };
        const timer = setTimeout(() => {
            try { p.kill(); } catch { /* already exited */ }
        }, 20_000);
        p.stdin.on('error', () => { /* child exited before reading stdin */ });
        p.stdout.on('data', d => { stdout += d; });
        p.stderr.on('data', d => { stderr += d; });
        p.on('error', e => finish(() => { strict ? reject(e) : resolve(null); }));
        p.on('close', code => finish(() => {
            if (code === 0 && !(strict && stderrIsError && stderr.trim())) return resolve(stdout);
            strict ? reject(new Error(`${path.basename(cmd)} exited ${code}: ${stderr.trim()}`)) : resolve(null);
        }));
        p.stdin.end(stdin ?? '');
    });
}

function runPowerShell(script: string, stdin?: string, strict = false): Promise<string | null> {
    const full = `$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'\n${script}`;
    const encoded = Buffer.from(full, 'utf16le').toString('base64');
    return run('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded], stdin, strict, false);
}

/** Read one secret from the OS credential store, or null if missing/unreadable. */
export async function readKeyringEntry(service: string, account: string): Promise<string | null> {
    assertSafeId('service', service);
    assertSafeId('account', account);
    switch (process.platform) {
        case 'darwin': {
            const out = await run('/usr/bin/security', ['find-generic-password', '-s', service, '-a', account, '-w']);
            if (out === null) return null;
            const v = out.trim();
            return v.startsWith(KEYRING_PREFIX) ? Buffer.from(v.slice(KEYRING_PREFIX.length), 'base64').toString('utf8') : v;
        }
        case 'win32': {
            const target = `${service}:${account}`;
            const out = await runPowerShell(`${WIN_CRED_TYPE}\n$b = [AgCred]::Read('${target}'); if ($b -ne $null) { [Console]::Out.Write($b) }`);
            return out ? Buffer.from(out.trim(), 'base64').toString('utf8') : null;
        }
        case 'linux':
            return await run('secret-tool', ['lookup', 'service', service, 'username', account]);
        default:
            return null;
    }
}

/** Write one secret to the OS credential store. Secret travels over stdin. */
export async function writeKeyringEntry(service: string, account: string, value: string): Promise<void> {
    assertSafeId('service', service);
    assertSafeId('account', account);
    switch (process.platform) {
        case 'darwin': {
            const encoded = KEYRING_PREFIX + Buffer.from(value, 'utf8').toString('base64');
            await run('/usr/bin/security', ['-i'], `add-generic-password -U -s ${service} -a ${account} -w ${encoded}\n`, true);
            return;
        }
        case 'win32': {
            const target = `${service}:${account}`;
            await runPowerShell(
                `${WIN_CRED_TYPE}\n[AgCred]::Write('${target}', '${account}', [Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()))`,
                Buffer.from(value, 'utf8').toString('base64'),
                true,
            );
            return;
        }
        case 'linux':
            await run('secret-tool', [
                'store', '--label', `Password for '${account}' on '${service}'`,
                'service', service, 'username', account,
            ], value, true);
            return;
        default:
            throw new Error(`no credential store support on ${process.platform}`);
    }
}

/** Delete one secret from the OS credential store (best-effort, does not throw if absent). */
export async function deleteKeyringEntry(service: string, account: string): Promise<void> {
    assertSafeId('service', service);
    assertSafeId('account', account);
    switch (process.platform) {
        case 'darwin':
            await run('/usr/bin/security', ['delete-generic-password', '-s', service, '-a', account]);
            return;
        case 'win32': {
            const target = `${service}:${account}`;
            await runPowerShell(`${WIN_CRED_TYPE}\n[AgCred]::Delete('${target}')`);
            return;
        }
        case 'linux':
            await run('secret-tool', ['clear', 'service', service, 'username', account]);
            return;
    }
}

/**
 * Batch-read multiple secrets under the same service.
 * On Windows, compiles AgCred once and passes account keys via stdin JSON.
 */
export async function readKeyringEntries(service: string, accounts: string[]): Promise<Map<string, string>> {
    assertSafeId('service', service);
    const out = new Map<string, string>();
    if (accounts.length === 0) return out;
    for (const a of accounts) assertSafeId('account', a);

    if (process.platform === 'win32') {
        const script = `${WIN_CRED_TYPE}
$res = @{}
$list = [Console]::In.ReadToEnd().Trim() | ConvertFrom-Json
foreach ($a in @($list)) {
  $b = [AgCred]::Read('${service}:' + $a)
  if ($b -ne $null) { $res[$a] = $b }
}
[Console]::Out.Write(($res | ConvertTo-Json -Compress))`;
        const raw = await runPowerShell(script, JSON.stringify(accounts));
        if (!raw || !raw.trim()) return out;
        try {
            const parsed: unknown = JSON.parse(raw.trim());
            if (!isRecord(parsed)) {
                log.warn(`readKeyringEntries: unexpected non-object JSON for service '${service}'`);
                return out;
            }
            for (const [k, b64] of Object.entries(parsed)) {
                if (typeof b64 === 'string' && b64.length > 0) {
                    out.set(k, Buffer.from(b64, 'base64').toString('utf8'));
                }
            }
        } catch (err: unknown) {
            log.warn(`readKeyringEntries: failed to parse PowerShell JSON for '${service}':`, errorMessage(err));
        }
        return out;
    }

    const pairs = await Promise.all(accounts.map(async a => [a, await readKeyringEntry(service, a)] as const));
    for (const [a, v] of pairs) {
        if (v !== null) out.set(a, v);
    }
    return out;
}

/**
 * Batch-write multiple secrets under the same service.
 * On Windows, compiles AgCred once and feeds all secrets over stdin JSON.
 * On macOS, sends all commands in a single `security -i` invocation.
 */
export async function writeKeyringEntries(
    service: string,
    entries: Array<{ account: string; value: string }>,
): Promise<void> {
    assertSafeId('service', service);
    if (entries.length === 0) return;
    for (const e of entries) assertSafeId('account', e.account);

    if (process.platform === 'win32') {
        const payload = JSON.stringify(entries.map(e => ({
            a: e.account,
            v: Buffer.from(e.value, 'utf8').toString('base64'),
        })));
        const script = `${WIN_CRED_TYPE}
$items = [Console]::In.ReadToEnd().Trim() | ConvertFrom-Json
foreach ($it in @($items)) {
  [AgCred]::Write('${service}:' + $it.a, $it.a, [Convert]::FromBase64String($it.v))
}`;
        await runPowerShell(script, payload, true);
        return;
    }

    if (process.platform === 'darwin') {
        const cmds = entries.map(e => {
            const encoded = KEYRING_PREFIX + Buffer.from(e.value, 'utf8').toString('base64');
            return `add-generic-password -U -s ${service} -a ${e.account} -w ${encoded}`;
        }).join('\n') + '\n';
        await run('/usr/bin/security', ['-i'], cmds, true);
        return;
    }

    await Promise.all(entries.map(e => writeKeyringEntry(service, e.account, e.value)));
}
