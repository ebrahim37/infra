// Single-line footer. Quota comes from Codex rate-limit events and headers or
// Antigravity's quota event API, without additional model requests.
import { homedir } from "node:os";
import { sep } from "node:path";
import { getPromptCacheTtlMs } from "@earendil-works/pi-ai";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { truncateToWidth, visibleWidth } from "@earendil-works/pi-tui";

type QuotaWindow = { percent: number; resetAt?: number };
type Remaining = { h5?: QuotaWindow; d7?: QuotaWindow };
type CodexWindow = {
	used_percent?: number;
	window_minutes?: number | null;
	resets_at?: number;
	reset_at?: number;
	reset_after_seconds?: number;
};
type AntigravityBucket = { window: string; remainingFraction: number; resetTime?: string };
type AntigravityQuota = { groups: { displayName: string; buckets: AntigravityBucket[] }[] };

const percent = (value: number) => Math.max(0, Math.min(100, Math.round(value)));
const tokens = (n: number) => n < 1000 ? `${n}` : `${Math.round(n / 100) / 10}k`;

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
					const divider = theme.fg("dim", " · ");
					const branch = footerData.getGitBranch();
					const usage = ctx.getContextUsage();
					const context = usage?.tokens != null && usage.percent != null
						? `context ${Math.round(usage.percent)}% (${tokens(usage.tokens)}/${tokens(usage.contextWindow)})`
						: "context —";
					const left = [
						theme.fg("accent", ctx.model ? `${ctx.model.id} ${pi.getThinkingLevel()}` : "no model"),
						theme.fg("success", `${cwd}${branch ? ` (${branch})` : ""}`),
						theme.fg("toolTitle", context),
					].join(divider);
					const cache = cacheText(ctx);
					const withCache = (space: number) => {
						const text = cache ? left + divider + theme.fg("mdLink", cache) : left;
						return truncateToWidth(visibleWidth(text) <= space ? text : left, space);
					};
					const provider = ctx.model?.provider;
					if (!provider || (provider !== "openai-codex" && !provider.startsWith("antigravity-acp"))) {
						return [withCache(width)];
					}
					const quota = remaining.get(provider);
					const right = [
						theme.fg("warning", quotaText("weekly", quota?.d7)),
						theme.fg("error", quotaText("5h", quota?.h5)),
					].join(divider);
					const leftWidth = width - visibleWidth(right) - visibleWidth(divider);
					if (leftWidth < 12) return [withCache(width)];
					const content = withCache(leftWidth);
					return [content + " ".repeat(leftWidth - visibleWidth(content)) + divider + right];
				},
			};
		});
	}

	// codex names its windows primary and secondary, their length tells which is which
	function codex(windows: CodexWindow[]) {
		const quota = { ...remaining.get("openai-codex") };
		for (const window of windows) {
			const key = window.window_minutes === 300 ? "h5" : window.window_minutes === 10080 ? "d7" : undefined;
			if (!key || window.used_percent == null || !Number.isFinite(window.used_percent)) continue;
			const epoch = window.resets_at ?? window.reset_at;
			const resetAt = epoch != null && epoch > 0 ? epoch * 1000
				: window.reset_after_seconds != null ? Date.now() + window.reset_after_seconds * 1000
				: quota[key]?.resetAt;
			quota[key] = { percent: percent(100 - window.used_percent), resetAt };
		}
		remaining.set("openai-codex", quota);
		requestRender?.();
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

	pi.on("session_start", (_event, ctx) => {
		installFooter(ctx);
		antigravity(ctx);
	});
	pi.on("model_select", (_event, ctx) => antigravity(ctx));
	pi.on("agent_settled", (_event, ctx) => antigravity(ctx));
}
