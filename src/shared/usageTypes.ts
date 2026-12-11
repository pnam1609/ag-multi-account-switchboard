/**
 * Pure usage-statistics data types shared by extension host and browser webview.
 * Zero Node/vscode imports so tsconfig.webview.json can typecheck cleanly.
 */

/** Time-bucketed token usage */
export interface TokenBucket {
    input: number;
    output: number;
    cache: number;        // cacheRead — kept as 'cache' for backward compat
    cacheWrite: number;   // cache creation tokens
    reasoning: number;    // thinking/reasoning tokens
    calls: number;
}

/** Daily breakdown entry */
export interface DailyBucket extends TokenBucket {
    date: string;  // YYYY-MM-DD
}

/** Hourly breakdown entry (aggregated across all days) */
export interface HourlyBucket extends TokenBucket {
    hour: number;  // 0-23
}

/** Per-1M-token rates a cost was computed with. */
export interface ModelRates { input: number; output: number; cache: number; reasoning: number }

/** Model breakdown entry */
export interface ModelBucket extends TokenBucket {
    displayName: string;
    /**
     * Rates resolved in the extension host from the model id. The live
     * catalog is keyed by id and only the host has it; sending the rates lets
     * the sidebar and the dashboard price the same model the same way.
     */
    rates?: ModelRates;
}

/** Cascade/conversation breakdown */
export interface CascadeBucket extends TokenBucket {
    id: string;
    title: string;
}

/** Provider breakdown entry */
export interface ProviderBucket extends TokenBucket {
    provider: string;
    displayName: string;
}

/** Day-of-week aggregation (Mon=0 .. Sun=6) */
export interface WeekdayBucket extends TokenBucket {
    day: number;       // 0=Mon .. 6=Sun
    label: string;     // "Mon", "Tue" ...
}

/** Monthly breakdown per model (for tooltip) */
export interface MonthlyModelEntry {
    displayName: string;
    rates?: ModelRates;
    tokens: number;
    cost: number;
    inp: number;
    out: number;
    cache: number;
    cacheWrite?: number;
    reas: number;
}

/** Calendar month bucket (filter-independent) */
export interface MonthlyBucket extends TokenBucket {
    key: string;       // YYYY-MM
    label: string;     // "Jan", "Feb" etc.
    total: number;
    cost: number;
    topModels: MonthlyModelEntry[];
}

/** Full deep analytics stats */
export interface DeepUsageStats {
    totalTokens: number;
    totalInput: number;
    totalOutput: number;
    totalCache: number;
    totalCacheWrite: number;
    totalReasoning: number;
    totalCalls: number;
    daysActive: number;
    cacheRate: number;
    dateRange: { from: string; to: string };
    daily: DailyBucket[];
    hourly: HourlyBucket[];
    models: ModelBucket[];
    cascades: CascadeBucket[];
    providers: ProviderBucket[];
    weekday: WeekdayBucket[];
    monthly: MonthlyBucket[];  // filter-independent, data-driven
}
