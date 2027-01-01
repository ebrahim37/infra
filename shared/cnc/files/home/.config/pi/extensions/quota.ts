// Single-line footer. Quota comes from Codex's account usage API and rate-limit
// events/headers, or Antigravity's quota event API. No extra inference requests.
import { homedir } from "node:os";
import { sep } from "node:path";
import { getPromptCacheTtlMs } from "@earendil-works/pi-ai";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { rgbColor, truncateToWidth, visibleWidth } from "@earendil-works/pi-tui";

type QuotaWindow = { percent: number; resetAt?: number };
type Remaining = { h5?: QuotaWindow; d7?: QuotaWindow };
type CodexWindow = {
	used_percent?: number;
	window_minutes?: number | null;
	resets_at?: number;
	reset_at?: number;
	reset_after_seconds?: number;
};
type CodexUsageWindow = Omit<CodexWindow, "window_minutes"> & { limit_window_seconds?: number };
const codexUsageUrl = "https://chatgpt.com/backend-api/wham/usage";

type AntigravityBucket = { window: string; remainingFraction: number; resetTime?: string };
type AntigravityQuota = { groups: { displayName: string; buckets: AntigravityBucket[] }[] };

const percent = (value: number) => Math.max(0, Math.min(100, Math.round(value)));
const tokens = (n: number) => n < 1000 ? `${n}` : `${Math.round(n / 100) / 10}k`;

const footerPalette = {
	dark: {
		model: rgbColor(0xc4, 0xb5, 0xfd),
		cwd: rgbColor(0x7d, 0xd3, 0xfc),
		context: rgbColor(0x86, 0xef, 0xac),
		cache: rgbColor(0xfd, 0xe6, 0x8a),
		weekly: rgbColor(0xfd, 0xba, 0x74),
		short: rgbColor(0xfd, 0xa4, 0xaf),
	},
	light: {
		model: rgbColor(0x6d, 0x28, 0xd9),
		cwd: rgbColor(0x03, 0x69, 0xa1),
		context: rgbColor(0x16, 0x65, 0x34),
		cache: rgbColor(0x85, 0x4d, 0x0e),
		weekly: rgbColor(0x9a, 0x34, 0x12),
		short: rgbColor(0x9f, 0x12, 0x39),
	},
};

function quotaText(label: string, quota?: QuotaWindow) {
	if (!quota) return `${label} —`;
	const text = `${label} ${quota.percent}%`;
	if (!Number.isFinite(quota.resetAt)) return text;
	const mins = Math.max(0, Math.ceil(((quota.resetAt ?? 0) - Date.now()) / 60_000));
	const hours = Math.floor(mins / 60);
	const time = hours >= 24 ? `${Math.floor(hours / 24)}d ${hours % 24}h`
		: hours ? `${hours}h ${mins % 60}m` : `${mins}m`;
	return `${text} (${time})`;
}

function cacheText(ctx: ExtensionContext) {
	const model = ctx.model;
	if (!model || model.cost.cacheRead <= 0) return;
	const entry = ctx.sessionManager.getBranch().findLast((entry) =>
		entry.type === "message" && entry.message.role === "assistant" &&
		entry.message.provider === model.provider && entry.message.model === model.id &&
		entry.message.stopReason !== "error" && entry.message.stopReason !== "aborted");
	if (entry?.type !== "message" || entry.message.role !== "assistant") return "cache —";
	const { usage, timestamp } = entry.message;
	if (!usage.cacheRead && !usage.cacheWrite) return "cache miss";
	const age = Math.max(0, Date.now() - timestamp);
	const ttl = getPromptCacheTtlMs(model);
	if (ttl != null) return age < ttl ? `cache ~${Math.ceil((ttl - age) / 60_000)}m left` : "cache expired?";
	return `cache ${usage.cacheRead ? "hit" : "write"} ${Math.floor(age / 60_000)}m ago`;
}

export default function (pi: ExtensionAPI) {
	const remaining = new Map<string, Remaining>();

	let requestRender: (() => void) | undefined;
	let codexLookup: AbortController | undefined;
	let codexLiveRevision = 0;

	function installFooter(ctx: ExtensionContext) {
		const home = homedir();
		const cwd = ctx.cwd === home || ctx.cwd.startsWith(home + sep) ? `~${ctx.cwd.slice(home.length)}` : ctx.cwd;
		ctx.ui.setFooter((tui, theme, footerData) => {
			const redraw = () => tui.requestRender();
			requestRender = redraw;
			const unsubscribe = footerData.onBranchChange(redraw);
			const timer = setInterval(redraw, 60_000).unref();
			return {
				invalidate() {},
				dispose() {
					clearInterval(timer);
					unsubscribe();
					if (requestRender === redraw) requestRender = undefined;
				},
				render(width) {
					const palette = footerPalette[theme.appearance];
					const paint = (segment: keyof typeof palette, text: string) => theme.style(text, { fg: palette[segment] });
					const divider = theme.fg("dim", " · ");
					const branch = footerData.getGitBranch();
					const usage = ctx.getContextUsage();
					const context = usage?.tokens != null && usage.percent != null
						? `context ${Math.round(usage.percent)}% (${tokens(usage.tokens)}/${tokens(usage.contextWindow)})`
						: "context —";
					const left = [
						paint("model", ctx.model ? `${ctx.model.id} ${pi.getThinkingLevel()}` : "no model"),
						paint("cwd", `${cwd}${branch ? ` (${branch})` : ""}`),
						paint("context", context),
					].join(divider);
					const cache = cacheText(ctx);
					const withCache = (space: number) => {
						const text = cache ? left + divider + paint("cache", cache) : left;
						return truncateToWidth(visibleWidth(text) <= space ? text : left, space);
					};
					const provider = ctx.model?.provider;
					if (!provider || (provider !== "openai-codex" && !provider.startsWith("antigravity-acp"))) {
						return [withCache(width)];
					}
					const quota = remaining.get(provider);
					const paintQuota = (segment: "weekly" | "short", label: string, window?: QuotaWindow) => {
						const text = quotaText(label, window);
						return window && window.percent <= 15 ? theme.style(text, { fg: "error", bold: true }) : paint(segment, text);
					};
					const right = [paintQuota("weekly", "weekly", quota?.d7), paintQuota("short", "5h", quota?.h5)].join(divider);
					const leftWidth = width - visibleWidth(right) - 2;
					if (leftWidth < 12) return [withCache(width)];
					const content = withCache(leftWidth);
					return [content + " ".repeat(width - visibleWidth(right) - visibleWidth(content)) + right];
				},
			};
		});
	}

	// codex names its windows primary and secondary, their length tells which is which
	function codex(windows: CodexWindow[], live = true) {
		const quota = { ...remaining.get("openai-codex") };
		for (const window of windows) {
			const key = window.window_minutes === 300 ? "h5" : window.window_minutes === 10080 ? "d7" : undefined;
			if (!key || window.used_percent == null || !Number.isFinite(window.used_percent)) continue;
			if (live) codexLiveRevision++;
			const epoch = window.resets_at ?? window.reset_at;
			const resetAt = epoch != null && epoch > 0 ? epoch * 1000
				: window.reset_after_seconds != null ? Date.now() + window.reset_after_seconds * 1000
				: quota[key]?.resetAt;
			quota[key] = { percent: percent(100 - window.used_percent), resetAt };
		}
		remaining.set("openai-codex", quota);
		requestRender?.();
	}

	async function fetchCodexUsage(ctx: ExtensionContext) {
		const model = ctx.model;
		if (model?.provider !== "openai-codex" || codexLookup) return;
		if (!ctx.modelRegistry.isUsingOAuth(model)) return;
		const lookup = new AbortController();
		codexLookup = lookup;
		const revision = codexLiveRevision;
		try {
			const auth = (await ctx.modelRegistry.getProviderAuth(model.provider))?.auth;
			const token = auth?.apiKey;
			if (!token || lookup.signal.aborted) return;
			// Use the same account claim as the Codex transport, only for routing.
			const payload = JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString("utf8"));
			const account = payload?.["https://api.openai.com/auth"]?.chatgpt_account_id;
			if (typeof account !== "string" || !account) return;
			const response = await fetch(codexUsageUrl, {
				headers: { Authorization: `Bearer ${token}`, "ChatGPT-Account-Id": account, Accept: "application/json" },
				redirect: "error",
				signal: AbortSignal.any([lookup.signal, AbortSignal.timeout(5000)]),
			});
			if (!response.ok) return;
			const data = await response.json() as {
				rate_limit?: { primary_window?: CodexUsageWindow; secondary_window?: CodexUsageWindow };
			};
			// Don't overwrite newer usage from a model response that arrived during startup.
			if (lookup.signal.aborted || codexLiveRevision !== revision) return;
			const windows = [data?.rate_limit?.primary_window, data?.rate_limit?.secondary_window];
			codex(windows.flatMap((window) => window?.limit_window_seconds == null ? [] :
				[{ ...window, window_minutes: window.limit_window_seconds / 60 }]), false);
		} catch {
			// Leave unavailable quotas blank; normal Codex events can still fill them in.
		} finally {
			if (codexLookup === lookup) codexLookup = undefined;
		}
	}

	// the websocket transport sends codex.rate_limits events
	pi.on("provider_stream_event", (event) => {
		const data = event.data as { type?: string; rate_limits?: { primary?: CodexWindow; secondary?: CodexWindow } };
		if (event.provider !== "openai-codex" || data?.type !== "codex.rate_limits") return;
		codex([data.rate_limits?.primary ?? {}, data.rate_limits?.secondary ?? {}]);
	});

	pi.on("after_provider_response", (event, ctx) => {
		const header = (name: string) => (event.headers[name] === undefined ? undefined : Number(event.headers[name]));
		// sse sends codex's windows as headers
		if (ctx.model?.provider === "openai-codex") {
			codex(["primary", "secondary"].map((w) => ({
				used_percent: header(`x-codex-${w}-used-percent`),
				window_minutes: header(`x-codex-${w}-window-minutes`),
				reset_at: header(`x-codex-${w}-reset-at`),
				reset_after_seconds: header(`x-codex-${w}-reset-after-seconds`),
			})));
		}
	});

	// the provider caches its quota for 60s, asking after every run and model change is cheap
	function antigravity(ctx: ExtensionContext) {
		const model = ctx.model;
		if (!model?.provider.startsWith("antigravity-acp")) return;
		const reply = (result: { ok: boolean; quota?: AntigravityQuota }) => {
			if (!result.ok || !result.quota) return;
			// the model's group (its display name's words are in the model's), else the most used one
			const name = `${model.id} ${model.name}`.toLowerCase();
			const byGroup = result.quota.groups.map((group) => {
				const readBucket = (window: string): QuotaWindow | undefined => {
					const bucket = group.buckets.find((b) => b.window === window);
					if (!bucket) return;
					return { percent: percent(bucket.remainingFraction * 100), resetAt: bucket.resetTime ? Date.parse(bucket.resetTime) : undefined };
				};
				const matches = group.displayName.toLowerCase().split(/\s+/).every((word) => name.includes(word));
				return { matches, quota: { h5: readBucket("5h"), d7: readBucket("weekly") } };
			});
			const lowest = (q: Remaining) => Math.min(q.h5?.percent ?? 100, q.d7?.percent ?? 100);
			const chosen = byGroup.find((g) => g.matches) ?? byGroup.sort((a, b) => lowest(a.quota) - lowest(b.quota))[0];
			remaining.set(model.provider, chosen?.quota ?? {});
			requestRender?.();
		};
		pi.events.emit("antigravity-acp:quota:request", { reply });
	}

	function refreshQuota(ctx: ExtensionContext) {
		// Only fetch for the interactive footer, not headless or subagent runs.
		if (!requestRender) return;
		void fetchCodexUsage(ctx);
		antigravity(ctx);
	}

	pi.on("session_start", (_event, ctx) => installFooter(ctx));
	// Antigravity initializes its model registry in session_start. Wait until all
	// startup handlers have run before asking it for quota.
	pi.on("resources_discover", (_event, ctx) => refreshQuota(ctx));
	pi.on("session_shutdown", () => codexLookup?.abort());
	pi.on("model_select", (_event, ctx) => refreshQuota(ctx));
	pi.on("agent_settled", (_event, ctx) => {
		if (requestRender) antigravity(ctx);
	});
}
