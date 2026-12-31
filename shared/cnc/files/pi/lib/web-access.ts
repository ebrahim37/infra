// settings.json loads this in the researcher subagent: foreground children get no extensions of the
// parent, and settings can't name a path below PI_CODING_AGENT_DIR
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { installed } from "./installed.ts";

export default async (pi: ExtensionAPI) => (await installed("pi-web-access/index.ts"))(pi);
