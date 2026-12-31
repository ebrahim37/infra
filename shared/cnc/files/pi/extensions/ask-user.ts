import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";

const OTHER = "Something else (type an answer)";

export default function (pi: ExtensionAPI) {
	pi.registerTool({
		name: "ask_user",
		label: "ask_user",
		description: "Ask the user one question and wait for the answer. With options they pick one or type their own answer, without options they type it.",
		promptSnippet: "Ask the user a question that only they can answer",
		promptGuidelines: [
			"Use ask_user when a requirement or design decision is ambiguous, matters to the result and can't be settled from the code or docs. Put the recommended option first.",
		],
		parameters: Type.Object({
			question: Type.String({ description: "The question, understandable on its own" }),
			options: Type.Optional(Type.Array(Type.String(), { description: "2 to 5 short answers to choose from" })),
		}),
		exposure: "model-only",
		executionMode: "sequential",
		async execute(_id, { question, options = [] }, signal, _onUpdate, ctx) {
			const result = (text: string, answer?: string) => ({ content: [{ type: "text" as const, text }], details: { question, options, answer } });
			if (!ctx.hasUI) return result("No user is available in this mode. Take the safest reasonable option and state the assumption in your final answer.");
			let answer = options.length > 0 ? await ctx.ui.select(question, [...options, OTHER], { signal }) : undefined;
			if (options.length === 0 || answer === OTHER) answer = (await ctx.ui.input(question, "Your answer", { signal }))?.trim();
			if (!answer) return result("The user closed the question without answering. Don't ask it again: continue with a stated assumption, or stop if the work depends on it.");
			return result(`The user answered: ${answer}`, answer);
		},
	});

	pi.on("session_start", (_event, ctx) => {
		if (!ctx.hasUI) pi.setActiveTools(pi.getActiveTools().filter((name) => name !== "ask_user"));
	});
}
