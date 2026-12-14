/**
 * Runs the installed omp against a scripted model: a fake OpenAI-compatible
 * chat-completions server on 127.0.0.1, configured as a custom provider in a
 * scratch HOME. The model answers each agent request with the next turn's tool
 * calls, then with "done"; every request body is kept, so a test reads the
 * tool results omp sent back, by tool-call id.
 *
 * Isolation: HOME and TMPDIR are scratch dirs (the real ~/.omp is never read,
 * and omp's temp files stay in the scratch root), the env is PATH, HOME and
 * TMPDIR only, and config.yml turns off the setup wizard, update checks,
 * auto-update and marketplace auto-update. Every run is bounded: stdin is
 * closed and the process is killed (SIGKILL) at RUN_TIMEOUT_MS. The scratch
 * root stays until `removeRunDirs` (call it in afterEach), so a test can
 * resolve the paths omp reports; the session cwd's files are also kept as a
 * snapshot.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

/** Bounds one omp run; a scripted run takes 1.5-4 s here (omp 19.5.1, 2026-12-13). */
export const RUN_TIMEOUT_MS = 15_000;
/** Bounds a test making `runs` omp runs. */
export const testTimeout = (runs: number): number => runs * RUN_TIMEOUT_MS + 5_000;

export type ToolCall = { readonly id: string; readonly name: string; readonly arguments: unknown };
/** One assistant turn: the tool calls the scripted model makes at once. */
export type Turn = readonly ToolCall[];
/** What the probe hook records for each tool_call event. */
export type ProbeRecord = {
	readonly toolName: unknown;
	readonly toolCallId: unknown;
	readonly input: Readonly<Record<string, unknown>>;
	readonly cwd: unknown;
};

export type RunOptions = {
	readonly turns: readonly Turn[];
	/** Hook files to install, by file name, as source text. `__PROBE_OUT__` becomes the probe file's path as a JS string. */
	readonly hooks?: Readonly<Record<string, string>>;
	/** Where the hooks go, relative to the scratch HOME. */
	readonly hookDir?: string;
	/** Files to create in the session cwd before the run, by relative path. */
	readonly files?: Readonly<Record<string, string>>;
	/** YAML appended to the scratch config.yml. */
	readonly settings?: string;
	/** Extra omp arguments. */
	readonly args?: readonly string[];
};

export type OmpRun = {
	readonly code: number | null;
	readonly signal: string | null;
	readonly stderr: string;
	/** Tool results omp sent to the model, by tool-call id. */
	readonly results: ReadonlyMap<string, string>;
	readonly probe: readonly ProbeRecord[];
	/** The session cwd (`--cwd`), distinct from the dir omp is launched in; exists until `removeRunDirs`. */
	readonly work: string;
	/** The session cwd's files after the run, by relative path. */
	readonly files: ReadonlyMap<string, string>;
};

export const DEFAULT_HOOK_DIR = path.join(".omp", "agent", "hooks", "pre");

/** A hook that records every tool_call event and lets the call run. */
export const PROBE_HOOK = `import * as fs from "node:fs";
export default function (pi) {
	pi.on("tool_call", async (event, ctx) => {
		fs.appendFileSync(__PROBE_OUT__, JSON.stringify({ toolName: event.toolName, toolCallId: event.toolCallId, input: event.input, cwd: ctx.cwd }) + "\\n");
	});
}
`;

const BASE_SETTINGS = `startup:
  setupWizard: false
  checkUpdate: false
update:
  auto: false
marketplace:
  autoUpdate: "off"
`;

type Message = { readonly role: string; readonly tool_call_id?: string; readonly content?: unknown };
type ChatRequest = { readonly tools?: readonly unknown[]; readonly messages?: readonly Message[] };

const sse = (delta: unknown, finish: string | null): string =>
	`data: ${JSON.stringify({ id: "aca", object: "chat.completion.chunk", created: 0, model: "mock", choices: [{ index: 0, delta, finish_reason: finish }] })}\n\n`;

const wireCall = (call: ToolCall, index: number) => ({
	index,
	id: call.id,
	type: "function",
	function: { name: call.name, arguments: JSON.stringify(call.arguments) },
});

const toolCallStream = (turn: Turn): string =>
	`${sse({ role: "assistant", tool_calls: turn.map(wireCall) }, null)}${sse({}, "tool_calls")}data: [DONE]\n\n`;

const textStream = (text: string): string =>
	`${sse({ role: "assistant", content: text }, null)}${sse({}, "stop")}data: [DONE]\n\n`;

/** Agent requests carry the tools; omp's side requests (capability probes) don't, and get a plain answer. */
const reply = (request: ChatRequest, turns: readonly Turn[]): string => {
	if ((request.tools ?? []).length === 0) return textStream("391");
	const done = (request.messages ?? []).filter((m) => m.role === "assistant").length;
	return done < turns.length ? toolCallStream(turns[done]) : textStream("done");
};

const partText = (part: unknown): string =>
	typeof part === "object" && part !== null && typeof (part as { text?: unknown }).text === "string"
		? (part as { text: string }).text
		: "";

const contentText = (content: unknown): string =>
	typeof content === "string" ? content : Array.isArray(content) ? content.map(partText).join("") : "";

const toolResults = (requests: readonly ChatRequest[]): ReadonlyMap<string, string> =>
	new Map(
		requests
			.filter((r) => (r.tools ?? []).length > 0)
			.flatMap((r) => r.messages ?? [])
			.filter((m) => m.role === "tool" && typeof m.tool_call_id === "string")
			.map((m) => [m.tool_call_id as string, contentText(m.content)] as const),
	);

const readProbe = (file: string): readonly ProbeRecord[] =>
	fs.existsSync(file)
		? fs
				.readFileSync(file, "utf8")
				.split("\n")
				.filter((line) => line.trim() !== "")
				.map((line) => JSON.parse(line) as ProbeRecord)
		: [];

const snapshot = (dir: string): ReadonlyMap<string, string> =>
	new Map(
		fs
			.readdirSync(dir, { recursive: true, encoding: "utf8" })
			.filter((relative) => fs.statSync(path.join(dir, relative)).isFile())
			.map((relative) => [relative, fs.readFileSync(path.join(dir, relative), "utf8")] as const),
	);

const modelsYml = (port: number): string => `providers:
  acamock:
    baseUrl: http://127.0.0.1:${port}/v1
    apiKey: dummy-key
    api: openai-completions
    models:
      - id: mock
        name: mock
`;

const writeFiles = (dir: string, files: Readonly<Record<string, string>>): void => {
	for (const [relative, text] of Object.entries(files)) {
		fs.mkdirSync(path.dirname(path.join(dir, relative)), { recursive: true });
		fs.writeFileSync(path.join(dir, relative), text);
	}
};

const withProbePath = (hooks: Readonly<Record<string, string>>, probeFile: string): Record<string, string> =>
	Object.fromEntries(
		Object.entries(hooks).map(([name, source]) => [name, source.replaceAll("__PROBE_OUT__", JSON.stringify(probeFile))]),
	);

/** The omp on PATH; a missing omp fails the run, naming it. */
export const ompBinary = (): string => {
	const bin = Bun.which("omp");
	if (!bin) throw new Error("omp is not on PATH: install oh-my-pi (omp) to run these tests");
	return bin;
};

const runDirs: string[] = [];

/** Removes the scratch roots of every run so far. */
export const removeRunDirs = (): void => {
	runDirs.splice(0).forEach((dir) => fs.rmSync(dir, { recursive: true, force: true }));
};

/**
 * The real path of `p` when it exists, else `p` unchanged. omp reports some
 * paths through a symlink (/private/tmp as /tmp), so paths are compared real.
 */
export const realPath = (p: unknown): unknown => (typeof p === "string" && fs.existsSync(p) ? fs.realpathSync(p) : p);

export const runOmp = async (options: RunOptions): Promise<OmpRun> => {
	const omp = ompBinary();
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "aca-omp-test-"));
	runDirs.push(root);
	const home = path.join(root, "home");
	const work = path.join(root, "work");
	const tmp = path.join(root, "tmp");
	const probeFile = path.join(root, "probe.jsonl");
	const requests: ChatRequest[] = [];
	const server = Bun.serve({
		hostname: "127.0.0.1",
		port: 0,
		async fetch(req) {
			if (!new URL(req.url).pathname.endsWith("/chat/completions")) return new Response("{}", { status: 404 });
			const request = (await req.json()) as ChatRequest;
			requests.push(request);
			return new Response(reply(request, options.turns), { headers: { "content-type": "text/event-stream" } });
		},
	});
	try {
		fs.mkdirSync(work, { recursive: true });
		fs.mkdirSync(tmp, { recursive: true });
		writeFiles(work, options.files ?? {});
		writeFiles(home, {
			".omp/agent/models.yml": modelsYml(server.port),
			".omp/agent/config.yml": BASE_SETTINGS + (options.settings ?? ""),
		});
		writeFiles(path.join(home, options.hookDir ?? DEFAULT_HOOK_DIR), withProbePath(options.hooks ?? {}, probeFile));
		const proc = Bun.spawn(
			[omp, "-p", "--model", "acamock/mock", "--no-session", "--cwd", work, ...(options.args ?? []), "run the probe"],
			{
				cwd: root,
				env: { PATH: process.env.PATH ?? "", HOME: home, TMPDIR: tmp },
				stdin: "ignore",
				stdout: "pipe",
				stderr: "pipe",
				timeout: RUN_TIMEOUT_MS,
				killSignal: "SIGKILL",
			},
		);
		const [, stderr, code] = await Promise.all([
			new Response(proc.stdout).text(),
			new Response(proc.stderr).text(),
			proc.exited,
		]);
		return {
			code: proc.signalCode ? null : code,
			signal: proc.signalCode,
			stderr,
			results: toolResults(requests),
			probe: readProbe(probeFile),
			work,
			files: snapshot(work),
		};
	} finally {
		server.stop(true);
	}
};
