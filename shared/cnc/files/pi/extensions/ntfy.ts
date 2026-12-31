// ntfy and a terminal bell when pi waits for an answer, decision or approval (any blocking prompt)
// and when it is done
// NTFY_URL is the topic's url, NTFY_TOKEN its access token
import { hostname } from "node:os";
import { basename } from "node:path";
import { readFile } from "node:fs/promises";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";

// kept here across /reload and out of the environment of the agent's commands, whose output the model sees
const kept = globalThis as { ntfyToken?: string };
kept.ntfyToken ??= process.env.NTFY_TOKEN?.trim();
delete process.env.NTFY_TOKEN;

export default function (pi: ExtensionAPI) {
	// a background subagent, or a pi that another pi's bash tool runs: the outer one notifies
	if (process.env.PI_SUBAGENT_CHILD === "1" || (process.env.PI_SESSION_ID && !process.stdout.isTTY)) return;

	const url = process.env.NTFY_URL ?? "https://ntfy.ebra.dev/omp";
	const host = (process.env.HOSTNAME || hostname()).split(".")[0];
	// a prompt span (nested prompts are one) or a settled run notifies once
	let waiting = false;
	let answered = 0;
	const background = new Set<string>();

	async function tmuxWindow() {
		if (!process.env.TMUX) return undefined;
		const args = ["display-message", "-p", "-t", process.env.TMUX_PANE ?? "", "#S:#I"];
		const result = await pi.exec("tmux", args, { timeout: 2000 }).catch(() => undefined);
		return result?.code === 0 ? result.stdout.trim() : undefined;
	}

	async function post(ctx: ExtensionContext, message: string, tags: string): Promise<string | undefined> {
		if (!url) return "NTFY_URL is not set";
		const where = [host, basename(ctx.cwd), await tmuxWindow()].filter(Boolean).join(" · ");
		// headers are latin-1, ntfy decodes rfc 2047
		const title = `=?UTF-8?B?${Buffer.from(`pi on ${where}`).toString("base64")}?=`;
		const headers: Record<string, string> = { Title: title, Tags: tags, Priority: "high" };
		const token = kept.ntfyToken ||
			(await readFile("/etc/secrets/ntfy_token", "utf8").catch(() => "")).trim() ||
			(await readFile("/run/secrets/ntfy_token", "utf8").catch(() => "")).trim();
		if (token) headers.Authorization = `Bearer ${token}`;
		try {
			const response = await fetch(url, { method: "POST", headers, body: message, signal: AbortSignal.timeout(5000) });
			if (response.ok) return undefined;
			if (response.status === 401) return "the server rejected NTFY_TOKEN (HTTP 401)";
			if (response.status === 403) return token ? "NTFY_TOKEN may not publish to this topic (HTTP 403)" : "NTFY_TOKEN is not set and the topic needs one (HTTP 403)";
			return `HTTP ${response.status}`;
		} catch (error) {
			// an invalid header's message would quote the token
			if (token && String(error).includes(token)) return "NTFY_TOKEN has characters a token can't have";
			return String(error);
		}
	}

	async function send(ctx: ExtensionContext, message: string, tags: string) {
		// tmux passes it on to the terminal, foot can turn it into a desktop notification
		if (process.stdout.isTTY) process.stdout.write("\x07");
		const problem = await post(ctx, message, tags);
		if (problem && ctx.hasUI) ctx.ui.notify(`ntfy: ${problem}`, "warning");
		else if (problem) console.error(`ntfy: ${problem}`);
		return !problem;
	}

	// not awaited in a session, a slow server would hold pi up; pi -p would exit before it is sent
	const notify = (ctx: ExtensionContext, message: string, tags: string) => {
		const sent = send(ctx, message, tags).then(() => {}, () => {});
		return ctx.hasUI ? undefined : sent;
	};

	pi.on("ui_prompt_start", (event, ctx) => {
		// a screen the user opened with a command, or the next step of the prompt they just answered
		if (waiting || (event.kind === "custom" && ctx.isIdle()) || Date.now() - answered < 1000) return;
		waiting = true;
		return notify(ctx, event.title || "pi is waiting for you", "robot,speech_balloon");
	});

	pi.on("ui_prompt_end", () => {
		waiting = false;
		answered = Date.now();
	});

	// background subagents wake the agent when they finish, it is done after that
	pi.events.on("subagent:async-started", (run) => void background.add((run as { id: string }).id));
	pi.events.on("subagent:async-complete", (run) => {
		const { id, runId } = run as { id?: string; runId?: string };
		for (const done of [id, runId]) if (done) background.delete(done);
	});

	// an aborted run was stopped by someone at the terminal
	pi.on("agent_settled", (event, ctx) => {
		if (!event.aborted && background.size === 0) return notify(ctx, "pi is done", "robot,white_check_mark");
	});

	pi.registerCommand("ntfy-test", {
		description: "Send a test notification",
		handler: async (_args, ctx) => {
			if (await send(ctx, "test", "robot")) ctx.ui.notify("ntfy: sent", "info");
		},
	});
}
