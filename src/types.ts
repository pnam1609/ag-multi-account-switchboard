import type { TokenBaseData, WorkspaceContextData } from './services/tokenBase';

/** Tracked account metadata (stored in globalState) */
export interface TrackedAccount {
    id: string;
    email: string;
    name: string;
    addedAt: number;
}

/** Stored token data (stored in Secrets API) */
export interface StoredTokens {
    access_token: string;
    refresh_token: string;
    expiry_timestamp: number;
}

/** Parsed model quota from remote API */
export interface QuotaModel {
    name: string;
    percentage: number;
    resetTime: string;
    resetTimeRaw: string;
}

/** Full quota result for a tracked account */
export interface AccountQuota {
    account: TrackedAccount;
    models: QuotaModel[];
    tier: string | null;
    tierName: string | null;
    isForbidden: boolean;
    isError: boolean;
    errorMessage?: string;
    lastUpdated: number;
}

/** Local language server connection info */
export interface ServerInfo {
    port: number;
    csrfToken: string;
    protocol: 'http' | 'https';
    /** HTTPS server port for cascade trajectory endpoints (differs from extension_server_port) */
    httpsPort?: number;
}

/** Options for programmatic IDE account switching */
export interface SwitchAccountOptions {
    email: string;
    name: string;
    accessToken: string;
    refreshToken: string;
    expiryTimestamp: number;
}

// ==================== Account Card Types (SSOT for sidebar render) ====================

/** Single model's quota — unified from both local LS and remote API */
export interface ModelCard {
    id: string;
    label: string;
    pct: number;
    resetTime: string;
    isLocal: boolean;
    /** Effort tiers collapsed into this row, e.g. ['Low','Medium','High']. */
    tiers?: string[];
}

/**
 * Pre-processed account card — renderer does ZERO logic.
 * Built by quotaManager.buildAccountCards(), consumed by webview renderAll().
 */
export interface AccountCard {
    email: string;
    name?: string;
    isActive: boolean;
    trackingId?: string;        // only for tracked accounts (switch/copy/remove)
    models: ModelCard[];
    bottleneck: ModelCard | null;
    tierName: string | null;
    tierId?: string | null;
    aiCredits: number | null;
    promptCredits: number | null;
    promptCreditsMax: number | null;
    flowCredits: number | null;
    flowCreditsMax: number | null;
    resetTime: string;
    isError: boolean;
    errorMessage?: string;
    selectedModels: string[];   // status bar toggles (only relevant for local)
    isLocal: boolean;
    /** True when a local active account is not saved in trackedAccounts yet. */
    isUntracked?: boolean;
    /** True during account switch — LS hasn't adopted new identity yet */
    isTransitioning?: boolean;
    /** Target email during transition (the email being switched TO) */
    pendingEmail?: string;
    /**
     * This account was requested but the language server still reports another
     * one. Distinct from isActive so the panel can never present a switch as
     * finished before it has actually taken effect.
     */
    isPendingTarget?: boolean;
    /**
     * Epoch ms of the quota reading shown on this card, or 0 when nothing has
     * been fetched yet. The panel renders cards before the first refresh lands
     * and keeps the previous numbers when an account times out, so without this
     * the user cannot tell live figures from an old snapshot.
     */
    dataTimestamp?: number;
}

/** Unified state object passed to viewProvider.updateData() */
export interface ViewState {
    accountCards: AccountCard[];
    pinnedModels: Record<string, string>;
    tokenBase: TokenBaseData | null;
    workspaceContext: WorkspaceContextData | null;
    usageStats: DeepUsageStats | null;
}

// ==================== USS Topic Types ====================

/** Reverse-engineered USS row shape: { value: base64_protobuf, eTag: bigint } */
export interface USSRow {
    value: string;
    eTag: bigint;
    $typeName?: string;
}

/** USS topic subscription (reverse-engineered from IDE internals) */
export interface USSTopic {
    getState(): Record<string, USSRow> | null;
    onDidChange(handler: () => void): { dispose(): void };
}

// ==================== IDE Internal Types ====================

/** OAuth token info for USS uss-oauth topic */
export interface OAuthTokenInfo {
    accessToken: string;
    refreshToken: string;
    expiryDateSeconds: number;
    tokenType: string;
    isGcpTos: boolean;
}

/**
 * Typed accessor for the IDE's antigravityUnifiedStateSync API.
 * This API is injected by the IDE and is not part of the official vscode API.
 */
export interface USSApi {
    OAuthPreferences: {
        setOAuthTokenInfo(info: OAuthTokenInfo): Promise<void>;
        getOAuthTokenInfo(): Promise<string | null>;
    };
    UserStatus: {
        getUserStatus(): Promise<string | null>;
    };
    pushSerializedUpdateIPC(data: string): Promise<void>;
}

/** Typed HTTP error with status code (replaces monkey-patched Error) */
export class HttpError extends Error {
    constructor(public readonly statusCode: number, message: string) {
        super(message);
        this.name = 'HttpError';
    }
}

/** Fetched quota result returned by QuotaApiService */
export interface QuotaResult {
    models: QuotaModel[];
    tier: string | null;
    tierName: string | null;
    isForbidden: boolean;
    isError: boolean;
    errorMessage?: string;
}

// ==================== Local Quota Types ====================

/** Model quota info from local LS GetUserStatus response */
export interface ModelQuotaInfo {
    remainingFraction?: number;
    resetTime?: string;
}

/** Individual model config from LS response */
export interface ClientModelConfig {
    label?: string;
    modelOrAlias?: { model?: string };
    quotaInfo?: ModelQuotaInfo;
}

/** Local LS GetUserStatus response shape */
export interface LocalQuotaData {
    userStatus?: {
        email?: string;
        cascadeModelConfigData?: {
            clientModelConfigs?: ClientModelConfig[];
        };
        userTier?: {
            id?: string;
            name?: string;
            availableCredits?: Array<{ creditType: string; creditAmount: string }>;
        };
        planStatus?: {
            availablePromptCredits?: number;
            availableFlowCredits?: number;
            planInfo?: {
                monthlyPromptCredits?: number;
                monthlyFlowCredits?: number;
            };
        };
    };
}

// ==================== Deep Usage Stats Types ====================
export type {
    TokenBucket, DailyBucket, HourlyBucket, ModelRates, ModelBucket,
    CascadeBucket, ProviderBucket, WeekdayBucket, MonthlyModelEntry,
    MonthlyBucket, DeepUsageStats,
} from './shared/usageTypes';
import type { DeepUsageStats } from './shared/usageTypes';
