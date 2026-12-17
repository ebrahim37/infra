// ntfy and a terminal bell when pi waits for an answer, decision or approval (any blocking prompt)
// and when it is done
// NTFY_URL is the topic's url, NTFY_TOKEN an optional access token
import { hostname } from "node:os";
import { basename } from "node:path";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";

export default function (pi: ExtensionAPI) {
	const url = process.env.NTFY_URL;
	const host = (process.env.HOSTNAME || hostname()).split(".")[0];
	// a prompt span (nested prompts are one) or a settled run notifies once
	let waiting = false;

	async function tmuxWindow() {
		if (!process.env.TMUX) return undefined;
		const args = ["display-message", "-p", "-t", process.env.TMUX_PANE ?? "", "#S:#I"];
		const result = await pi.exec("tmux", args, { timeout: 2000 }).catch(() => undefined);
		return result?.code === 0 ? result.stdout.trim() : undefined;
	}

	async function send(ctx: ExtensionContext, message: string, tags: string) {
		// tmux passes it on to the terminal, foot can turn it into a desktop notification
		process.stdout.write("\x07");
		if (!url) return;
		const where = [host, basename(ctx.cwd), await tmuxWindow()].filter(Boolean).join(" · ");
		const headers: Record<string, string> = { Title: `pi on ${where}`, Tags: tags, Priority: "high" };
		if (process.env.NTFY_TOKEN) headers.Authorization = `Bearer ${process.env.NTFY_TOKEN}`;
		try {
			const response = await fetch(url, { method: "POST", headers, body: message, signal: AbortSignal.timeout(5000) });
			if (!response.ok) ctx.ui.notify(`ntfy: HTTP ${response.status}`, "warning");
		} catch (error) {
			ctx.ui.notify(`ntfy: ${error}`, "warning");
		}
	}

	pi.on("ui_prompt_start", async (event, ctx) => {
		if (waiting) return;
		waiting = true;
		await send(ctx, event.title || "pi is waiting for you", "robot,speech_balloon");
	});

	pi.on("ui_prompt_end", () => {
		waiting = false;
	});

	// an aborted run was stopped by someone at the terminal
	pi.on("agent_settled", async (event, ctx) => {
		if (!event.aborted) await send(ctx, "pi is done", "robot,white_check_mark");
	});

	pi.registerCommand("ntfy-test", {
		description: "Send a test notification",
		handler: async (_args, ctx) => send(ctx, "test", "robot"),
	});
}
