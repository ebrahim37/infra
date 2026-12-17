// the active provider's remaining 5-hour and 7-day quota in pi's footer, from what pi already
// receives: codex's rate-limit events and headers, the claude-bridge's rate-limit headers and the
// antigravity provider's quota event api (no extra requests, credentials or inference)
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";

type Remaining = { h5?: number; d7?: number };
type CodexWindow = { used_percent?: number; window_minutes?: number | null };
type AntigravityQuota = { groups: { displayName: string; buckets: { window: string; remainingFraction: number }[] }[] };

const percent = (value: number) => Math.max(0, Math.min(100, Math.round(value)));

export default function (pi: ExtensionAPI) {
	const remaining = new Map<string, Remaining>();

	function render(ctx: ExtensionContext) {
		const quota = ctx.model && remaining.get(ctx.model.provider);
		const parts = [quota?.h5 !== undefined && `5h ${quota.h5}%`, quota?.d7 !== undefined && `7d ${quota.d7}%`];
		const text = parts.filter(Boolean).join(" · ");
		ctx.ui.setStatus("quota", text || undefined);
	}

	// codex names its windows primary and secondary, their length tells which is which
	function codex(ctx: ExtensionContext, windows: CodexWindow[]) {
		const quota = { ...remaining.get("openai-codex") };
		for (const window of windows) {
			if (typeof window.used_percent !== "number") continue;
			if (window.window_minutes === 300) quota.h5 = percent(100 - window.used_percent);
			if (window.window_minutes === 10080) quota.d7 = percent(100 - window.used_percent);
		}
		remaining.set("openai-codex", quota);
		render(ctx);
	}

	// the websocket transport sends codex.rate_limits events
	pi.on("provider_stream_event", (event, ctx) => {
		const data = event.data as { type?: string; rate_limits?: { primary?: CodexWindow; secondary?: CodexWindow } };
		if (event.provider !== "openai-codex" || data?.type !== "codex.rate_limits") return;
		codex(ctx, [data.rate_limits?.primary ?? {}, data.rate_limits?.secondary ?? {}]);
	});

	pi.on("after_provider_response", (event, ctx) => {
		const header = (name: string) => (event.headers[name] === undefined ? undefined : Number(event.headers[name]));
		// sse sends codex's windows as headers
		if (ctx.model?.provider === "openai-codex") {
			codex(ctx, ["primary", "secondary"].map((w) => ({
				used_percent: header(`x-codex-${w}-used-percent`),
				window_minutes: header(`x-codex-${w}-window-minutes`),
			})));
		}
		// the bridge rebuilds anthropic's headers from claude code's rate_limit_event (utilization 0 to 1)
		if (ctx.model?.provider === "claude-bridge") {
			const quota = { ...remaining.get("claude-bridge") };
			const h5 = header("anthropic-ratelimit-unified-5h-utilization");
			const d7 = header("anthropic-ratelimit-unified-7d-utilization");
			if (h5 !== undefined && !Number.isNaN(h5)) quota.h5 = percent(100 - h5 * 100);
			if (d7 !== undefined && !Number.isNaN(d7)) quota.d7 = percent(100 - d7 * 100);
			remaining.set("claude-bridge", quota);
			render(ctx);
		}
	});

	// the provider caches its quota for 60s, asking after every run and model change is cheap
	function antigravity(ctx: ExtensionContext) {
		const model = ctx.model;
		render(ctx);
		if (!model?.provider.startsWith("antigravity-acp")) return;
		const reply = (result: { ok: boolean; quota?: AntigravityQuota }) => {
			if (!result.ok || !result.quota) return render(ctx);
			// the model's group (its display name's words are in the model's), else the most used one
			const name = `${model.id} ${model.name}`.toLowerCase();
			const byGroup = result.quota.groups.map((group) => {
				const fraction = (window: string) => group.buckets.find((b) => b.window === window)?.remainingFraction;
				const [h5, d7] = [fraction("5h"), fraction("weekly")].map((f) => (f === undefined ? undefined : percent(f * 100)));
				const matches = group.displayName.toLowerCase().split(/\s+/).every((word) => name.includes(word));
				return { matches, quota: { h5, d7 } };
			});
			const lowest = (q: Remaining) => Math.min(q.h5 ?? 100, q.d7 ?? 100);
			const chosen = byGroup.find((g) => g.matches) ?? byGroup.sort((a, b) => lowest(a.quota) - lowest(b.quota))[0];
			remaining.set(model.provider, chosen?.quota ?? {});
			render(ctx);
		};
		pi.events.emit("antigravity-acp:quota:request", { reply });
	}

	pi.on("session_start", (_event, ctx) => antigravity(ctx));
	pi.on("model_select", (_event, ctx) => antigravity(ctx));
	pi.on("agent_settled", (_event, ctx) => antigravity(ctx));
}
