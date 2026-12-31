// a package from settings.json, wherever PI_CODING_AGENT_DIR is
import { join } from "node:path";
import { getAgentDir, type ExtensionFactory } from "@earendil-works/pi-coding-agent";

export async function installed(path: string): Promise<ExtensionFactory> {
	return (await import(join(getAgentDir(), "npm/node_modules", path))).default;
}
