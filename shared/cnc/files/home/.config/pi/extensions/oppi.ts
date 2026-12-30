// what pi 1.12 lacks of oppi, https://github.com/huggingface/oppi at 7524422 (extension/oppi.ts,
// Apache-2.0): bash's default timeout, background jobs that outlive their call, head and tail
// truncation, collapsed progress bars; edit's diff; argument aliases
// left out: oppi's system prompt and tool list (they hide other extensions' tools, skills and pi's own
// sections), its read and write results (pi's are as good now) and its windows support
import { spawn } from "node:child_process";
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, renameSync, rmSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import {
	createBashToolDefinition,
	createEditToolDefinition,
	createReadToolDefinition,
	createWriteToolDefinition,
	getDocsPath,
	getReadmePath,
	getShellConfig,
	type ExtensionAPI,
	type ExtensionContext,
} from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";

const DEFAULT_TIMEOUT_S = 300;
const MAX_TIMEOUT_S = 24 * 3600;
const MAX_OUTPUT_CHARS = 12_000;
const MAX_DIFF_CHARS = 3_000;
const MAX_STRUCTURED_BYTES = 1024 * 1024; // pi's limit for codemode scripts
const KILL_GRACE_MS = 2_000;
const KEEP_OUTPUT_MS = 7 * 24 * 3600 * 1000;
const OUTPUT_DIR = join(process.env.XDG_CACHE_HOME || join(homedir(), ".cache"), "pi/output");

type Args = Record<string, unknown>;

const PATH = { file_path: "path", filePath: "path", filename: "path", file: "path", absolute_path: "path" };
const EDIT = { old_string: "oldText", new_string: "newText", old_str: "oldText", new_str: "newText" };

function alias(args: unknown, names: Record<string, string>): Args {
	const out = { ...(args as Args) };
	for (const [from, to] of Object.entries(names)) {
		if (!(from in out)) continue;
		out[to] ??= out[from];
		delete out[from];
	}
	return out;
}

// pi's validator names only what is missing, not what the tool takes
function required(tool: string, args: Args, params: Record<string, string>, names: string[]): Args {
	const missing = names.filter((name) => args[name] === undefined);
	if (missing.length === 0) return args;
	const unknown = Object.keys(args).filter((name) => !(name in params));
	throw new Error(
		`${tool}: missing ${missing.join(", ")}.${unknown.length ? ` Unknown: ${unknown.join(", ")}.` : ""} ` +
			`${tool} takes ${Object.entries(params).map(([name, type]) => `${name} (${type}${names.includes(name) ? "" : ", optional"})`).join(", ")}.`,
	);
}

export function collapseCarriageReturns(text: string): string {
	if (!text.includes("\r")) return text;
	return text.replace(/\r+\n/g, "\n").split("\n").map((line) => line.split("\r").findLast((part) => part !== "") ?? "").join("\n");
}

const countLines = (text: string) => (text === "" ? 0 : text.split("\n").length - (text.endsWith("\n") ? 1 : 0));

/** Keeps 1/3 head and 2/3 tail, cut at line ends: a failure's first error is at the start, its summary at the end. */
export function truncateMiddle(text: string, limit: number, path: string): string {
	if (text.length <= limit) return text;
	const headBudget = Math.floor(limit / 3);
	const tailBudget = limit - headBudget;
	let headEnd = text.lastIndexOf("\n", headBudget) + 1;
	if (headEnd < headBudget / 2) headEnd = headBudget;
	let tailStart = text.indexOf("\n", text.length - tailBudget) + 1;
	if (tailStart === 0 || tailStart > text.length - tailBudget / 2) tailStart = text.length - tailBudget;
	const head = text.slice(0, headEnd);
	const tail = text.slice(tailStart);
	const total = countLines(text);
	const first = countLines(head) + (head.endsWith("\n") ? 1 : 0);
	const last = total - countLines(tail) + (text[tailStart - 1] === "\n" ? 0 : 1);
	return `${head}${head.endsWith("\n") ? "" : "\n"}[... lines ${first}-${last} of ${total} omitted. Full output: ${path} (use grep -n or sed -n 'START,ENDp') ...]\n${tail}`;
}

function readRange(path: string, start: number, length: number): string {
	const buffer = Buffer.alloc(length);
	const fd = openSync(path, "r");
	try {
		let read = 0;
		while (read < length) {
			const n = readSync(fd, buffer, read, length - read, start + read);
			if (n <= 0) break;
			read += n;
		}
		// not from the middle of a character
		let from = 0;
		while (start > 0 && from < 4 && (buffer[from] & 0xc0) === 0x80) from++;
		return new TextDecoder().decode(buffer.subarray(from, read), { stream: true });
	} finally {
		closeSync(fd);
	}
}

/** The output for the model, and for codemode scripts. Bounded: a runaway command can write gigabytes. */
function readOutput(path: string, savedPath: string) {
	const size = statSync(path).size;
	if (size <= MAX_STRUCTURED_BYTES) {
		const text = collapseCarriageReturns(readRange(path, 0, size));
		return { text: truncateMiddle(text, MAX_OUTPUT_CHARS, savedPath), full: text, truncated: text.length > MAX_OUTPUT_CHARS, cut: false };
	}
	const head = collapseCarriageReturns(readRange(path, 0, 64 * 1024)).slice(0, MAX_OUTPUT_CHARS / 3);
	const tail = collapseCarriageReturns(readRange(path, size - 64 * 1024, 64 * 1024)).slice(-MAX_OUTPUT_CHARS * 2 / 3);
	const text = `${head}\n[... middle of ${(size / 1024 / 1024).toFixed(1)} MB omitted. Full output: ${savedPath} (use grep -n or sed -n 'START,ENDp') ...]\n${tail}`;
	return { text, full: text, truncated: true, cut: true };
}

const signal = (pid: number, sig: NodeJS.Signals) => {
	try {
		process.kill(pid, sig);
	} catch {}
};

/** The group's processes except background jobs, which a non-interactive shell starts with SIGINT ignored. */
function foreground(pgid: number): number[] {
	return readdirSync("/proc").filter((entry) => /^\d+$/.test(entry)).map(Number).filter((pid) => {
		try {
			const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
			if (Number(stat.slice(stat.lastIndexOf(")") + 2).split(" ")[2]) !== pgid) return false;
			const ignored = /SigIgn:\s*([0-9a-f]+)/.exec(readFileSync(`/proc/${pid}/status`, "utf8"))?.[1] ?? "0";
			return (BigInt(`0x${ignored}`) & 2n) === 0n;
		} catch {
			return false;
		}
	});
}

const running = new Set<number>();
let runs = 0;

async function run(command: string, timeoutS: number, abort: AbortSignal | undefined, onOutput: (path: string) => void, ctx: ExtensionContext, settings: { shellPath?: string }) {
	mkdirSync(OUTPUT_DIR, { recursive: true, mode: 0o700 });
	chmodSync(OUTPUT_DIR, 0o700);
	const path = join(OUTPUT_DIR, `${Date.now()}-${process.pid}-${++runs}.log`);
	const env: NodeJS.ProcessEnv = { ...process.env, PI_SESSION_ID: ctx.sessionManager.getSessionId() };
	const own = {
		PI_SESSION_FILE: ctx.sessionManager.getSessionFile(),
		PI_PROVIDER: ctx.model?.provider,
		PI_MODEL: ctx.model?.id,
		PI_REASONING_LEVEL: ctx.thinkingLevel,
	};
	for (const [name, value] of Object.entries(own)) {
		if (value) env[name] = value;
		else delete env[name];
	}
	const { shell, args } = getShellConfig(settings.shellPath);
	// a file, not a pipe: a background job can keep writing to it without blocking this call or dying of SIGPIPE
	const fd = openSync(path, "w", 0o600);
	const started = performance.now();
	const child = spawn(shell, [...args, command], { cwd: ctx.cwd, detached: true, stdio: ["ignore", fd, fd], env });
	closeSync(fd);
	let exited = false;
	const done = new Promise<{ code: number | null; sig: NodeJS.Signals | null }>((resolve, reject) => {
		child.once("error", reject);
		child.once("exit", (code, sig) => {
			exited = true;
			resolve({ code, sig });
		});
	});
	const pgid = child.pid;
	if (pgid === undefined) {
		await done;
		throw new Error("bash did not start");
	}
	running.add(pgid);
	let timedOut = false;
	const timer = setTimeout(async () => {
		timedOut = true;
		signal(-pgid, "SIGINT");
		for (const deadline = Date.now() + KILL_GRACE_MS; !exited && Date.now() < deadline; ) await new Promise((r) => setTimeout(r, 50));
		for (const pid of foreground(pgid)) signal(pid, "SIGKILL");
		if (!exited) signal(pgid, "SIGKILL");
	}, timeoutS * 1000);
	const progress = setInterval(() => {
		try {
			onOutput(path);
		} catch {}
	}, 1000);
	const onAbort = () => signal(-pgid, "SIGKILL");
	abort?.addEventListener("abort", onAbort, { once: true });
	if (abort?.aborted) onAbort();
	try {
		return { ...(await done), path, timedOut, aborted: abort?.aborted ?? false, seconds: Math.round((performance.now() - started) / 100) / 10 };
	} finally {
		running.delete(pgid);
		clearTimeout(timer);
		clearInterval(progress);
		abort?.removeEventListener("abort", onAbort);
	}
}

export default function (pi: ExtensionAPI) {
	const cwd = process.cwd();
	const bash = createBashToolDefinition(cwd);
	const read = createReadToolDefinition(cwd);
	const edit = createEditToolDefinition(cwd);
	const write = createWriteToolDefinition(cwd);

	pi.registerTool({
		...bash,
		description:
			`Run a bash command in a fresh shell in the working directory. Returns stdout and stderr; over ${MAX_OUTPUT_CHARS} characters, the start and end, with the full output saved to a file. ` +
			`Stopped after ${DEFAULT_TIMEOUT_S}s unless timeout is set. Background jobs keep running after the call.`,
		promptGuidelines: [
			"Start servers and long jobs in the background with their own log: nohup CMD > /tmp/NAME.log 2>&1 &",
			...(bash.promptGuidelines ?? []),
		],
		parameters: Type.Object({
			command: Type.String({ description: "Shell command to execute" }),
			timeout: Type.Optional(Type.Number({ description: `Seconds until the command is stopped (default ${DEFAULT_TIMEOUT_S})` })),
		}),
		prepareArguments: (args: unknown) => {
			const out = alias(args, { cmd: "command", script: "command", timeout_seconds: "timeout", timeoutSeconds: "timeout" });
			if (typeof out.timeout === "string" && /^\d+(\.\d+)?$/.test(out.timeout)) out.timeout = Number(out.timeout);
			return required("bash", out, { command: "string", timeout: "seconds" }, ["command"]) as { command: string; timeout?: number };
		},
		async execute(_id, { command, timeout = DEFAULT_TIMEOUT_S }, abort, onUpdate, ctx) {
			if (!Number.isFinite(timeout) || timeout <= 0) throw new Error(`Invalid timeout ${timeout}: give a positive number of seconds.`);
			if (!existsSync(ctx.cwd)) throw new Error(`Working directory does not exist: ${ctx.cwd}`);
			const settings = pi.getSettings() as { shellPath?: string; shellCommandPrefix?: string };
			const timeoutS = Math.min(timeout, MAX_TIMEOUT_S);
			let shown = 0;
			// only the terminal needs it, json mode would log every update
			const onOutput = (path: string) => {
				const size = statSync(path).size;
				if (ctx.mode !== "tui" || size === shown) return;
				shown = size;
				const length = Math.min(size, 4096);
				onUpdate?.({ content: [{ type: "text", text: collapseCarriageReturns(readRange(path, size - length, length)) }], details: undefined });
			};
			const full = settings.shellCommandPrefix ? `${settings.shellCommandPrefix}\n${command}` : command;
			const result = await run(full, timeoutS, abort, onOutput, ctx, settings);
			const savedPath = result.path.replace(/\.log$/, ".txt");
			const output = readOutput(result.path, savedPath);
			if (output.truncated) renameSync(result.path, savedPath);
			else rmSync(result.path, { force: true });

			const notes: string[] = [];
			const exitCode = result.code ?? (result.sig === "SIGKILL" ? 137 : result.sig === "SIGTERM" ? 143 : 130);
			if (result.aborted) notes.push("Command aborted");
			else if (result.timedOut)
				notes.push(`Command stopped after ${timeoutS} seconds. Run it with a larger timeout or in the background (nohup CMD > /tmp/NAME.log 2>&1 &) if it needs longer. Check any background jobs it had started.`);
			else if (exitCode !== 0) notes.push(`Command exited with code ${exitCode}${result.sig ? ` (${result.sig})` : ""}`);
			if (!result.timedOut && result.seconds >= 30) notes.push(`Took ${result.seconds} seconds`);
			const text = [output.text.trimEnd() || "(no output)", ...notes].join("\n\n");
			return {
				content: [{ type: "text", text }],
				details: output.truncated ? { fullOutputPath: savedPath } : undefined,
				structuredContent: {
					output: output.full,
					truncated: output.cut,
					...(output.cut ? { full_output_path: savedPath } : {}),
					exit_code: exitCode,
					wall_time_seconds: result.seconds,
				},
				isError: result.aborted || result.timedOut || exitCode !== 0,
			};
		},
	});

	pi.registerTool({
		...read,
		prepareArguments: (args: unknown) =>
			required("read", alias(args, { ...PATH, start_line: "offset" }), { path: "string", offset: "first line", limit: "number of lines" }, ["path"]) as { path: string },
	});

	pi.registerTool({
		...write,
		prepareArguments: (args: unknown) =>
			required("write", alias(args, { ...PATH, contents: "content" }), { path: "string", content: "string" }, ["path", "content"]) as { path: string; content: string },
	});

	pi.registerTool({
		...edit,
		description:
			"Edit one file by exact text replacement. Each edits[].oldText must match exactly one place in the original file and edits must not overlap. Put all changes to a file in one call. Returns the changed lines.",
		prepareArguments: (args: unknown) => {
			const out = alias(args, { ...PATH, ...EDIT });
			if (Array.isArray(out.edits)) out.edits = out.edits.map((e) => alias(e, EDIT));
			const prepared = edit.prepareArguments ? edit.prepareArguments(out) : out;
			return required("edit", prepared as Args, { path: "string", edits: "list of {oldText, newText}" }, ["path", "edits"]) as ReturnType<NonNullable<typeof edit.prepareArguments>>;
		},
		async execute(...args) {
			const result = await edit.execute(...args);
			const diff = result.details?.diff ?? "";
			if (!diff) return result;
			const shown = diff.length > MAX_DIFF_CHARS ? `${diff.slice(0, diff.lastIndexOf("\n", MAX_DIFF_CHARS))}\n[... rest of the diff omitted]` : diff;
			return { ...result, content: [...result.content, { type: "text", text: shown }] };
		},
	});

	pi.on("before_agent_start", (event) => {
		const options = event.systemPromptOptions;
		if (options.customPrompt || options.forceSystemPrompt !== undefined) return;
		options.sections.docs = `Read these only for questions about pi itself (extensions, skills, settings, providers): ${getReadmePath()} and ${getDocsPath()}`;
	});

	pi.on("session_start", () => {
		if (!existsSync(OUTPUT_DIR)) return;
		for (const name of readdirSync(OUTPUT_DIR)) {
			const path = join(OUTPUT_DIR, name);
			try {
				if (Date.now() - statSync(path).mtimeMs > KEEP_OUTPUT_MS) rmSync(path);
			} catch {}
		}
	});

	pi.on("session_shutdown", () => {
		for (const pgid of running) signal(-pgid, "SIGKILL");
	});
}
