/**
 * What the installed oh-my-pi (omp) does, for the facts the omp hook
 * (`omp/aca-safety-net.ts`) and `src/omp.rs` rely on. Each test runs the omp
 * on PATH against a scripted model (`omp/harness.ts`) and reads what reached
 * the hook and the tool results omp sent back.
 *
 * Run with `just test-omp` (part of `just ci`). Every test runs, and fails
 * when omp, bun or python is missing. Assertions read only tool results, hook
 * records and files, never the scripted tool-call arguments; expected outputs
 * are computed by the code that runs, so their text isn't in the input.
 */
import { afterEach, describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
	type OmpRun,
	PROBE_HOOK,
	type ProbeRecord,
	RUN_TIMEOUT_MS,
	realPath,
	removeRunDirs,
	runOmp,
	testTimeout,
} from "./omp/harness";

afterEach(removeRunDirs);

/** This call's tool result, after checking the run ended cleanly and omp answered the call. */
const resultOf = (run: OmpRun, id: string): string => {
	expect({ code: run.code, signal: run.signal, stderr: run.code === 0 ? "" : run.stderr }).toStrictEqual({
		code: 0,
		signal: null,
		stderr: "",
	});
	const result = run.results.get(id);
	expect(result).toBeString();
	return result as string;
};

/** What the probe hook saw for this call. */
const probeOf = (run: OmpRun, id: string): ProbeRecord => {
	const seen = run.probe.find((record) => record.toolCallId === id);
	expect(seen).toBeDefined();
	return seen as ProbeRecord;
};

const validationError = (tool: string, field: string): RegExp =>
	new RegExp(`Validation failed for tool "${tool}":\\n\\s+- ${field}:`);

test("omp, bun and python must be installed", () => {
	expect({ omp: Bun.which("omp"), bun: Bun.which("bun"), python: Bun.which("python") }).toStrictEqual({
		omp: expect.any(String),
		bun: expect.any(String),
		python: expect.any(String),
	});
	const home = fs.mkdtempSync(path.join(os.tmpdir(), "aca-omp-version-"));
	try {
		const version = Bun.spawnSync(["omp", "--version"], {
			env: { PATH: process.env.PATH ?? "", HOME: home },
			stdin: "ignore",
			timeout: RUN_TIMEOUT_MS,
			killSignal: "SIGKILL",
		});
		const text = version.stdout.toString().trim();
		console.log(`omp under test: ${text}`);
		expect(text).toMatch(/^omp\/\d+\.\d+\.\d+/);
	} finally {
		fs.rmSync(home, { recursive: true, force: true });
	}
});

describe("omp hooks", () => {
	// Fact:     a tool_call hook event carries the tool name as toolName and its arguments as input, and the hook context carries the session cwd
	// Fails if: omp renamed toolName/input or dropped ctx.cwd: the recorded fields would be undefined
	// Scope:    omp is launched in another dir with --cwd <work>, so ctx.cwd can only match by coming from --cwd (omp
	//           chdirs into --cwd, so the hook's process.cwd() equals it as well). Paths are compared real: omp
	//           reports /private/tmp as /tmp.
	test(
		"omp must pass the tool name, input and session cwd to tool_call hooks",
		async () => {
			const run = await runOmp({
				hooks: { "probe.ts": PROBE_HOOK },
				turns: [[{ id: "call-558", name: "bash", arguments: { command: "printf 'aca-%s' 558", timeout: 9 } }]],
			});
			expect(resultOf(run, "call-558")).toContain("aca-558");
			const seen = probeOf(run, "call-558");
			expect(seen.toolName).toBe("bash");
			expect(seen.input).toStrictEqual({ command: "printf 'aca-%s' 558", timeout: 9 });
			expect(realPath(seen.cwd)).toBe(realPath(run.work));
		},
		testTimeout(1),
	);

	// Fact:     a hook that throws or returns { block: true, reason } stops the tool call and shows the reason to the model
	// Fails if: omp ran the tool anyway, or swallowed the reason: side.txt would exist, or the tool result would lack the reason
	// Control:  a hook that returns nothing lets the same call run and create side.txt
	test(
		"omp must stop a tool call when a hook blocks it or throws",
		async () => {
			const touch = [[{ id: "call-566", name: "bash", arguments: { command: "touch side.txt" } }]];
			const blocked = await runOmp({
				hooks: {
					"block.ts": `export default function (pi) { pi.on("tool_call", async () => ({ block: true, reason: ["aca", "block", "reason"].join("-") })); }\n`,
				},
				turns: touch,
			});
			expect(resultOf(blocked, "call-566")).toContain("aca-block-reason");
			expect(blocked.files.has("side.txt")).toBe(false);

			const thrown = await runOmp({
				hooks: {
					"throw.ts": `export default function (pi) { pi.on("tool_call", async () => { throw new Error(["aca", "hook", "crash"].join("-")); }); }\n`,
				},
				turns: touch,
			});
			expect(resultOf(thrown, "call-566")).toContain("aca-hook-crash");
			expect(thrown.files.has("side.txt")).toBe(false);

			const allowed = await runOmp({
				hooks: { "allow.ts": `export default function (pi) { pi.on("tool_call", async () => undefined); }\n` },
				turns: touch,
			});
			expect(resultOf(allowed, "call-566")).not.toContain("aca-");
			expect(allowed.files.has("side.txt")).toBe(true);
		},
		testTimeout(3),
	);

	// Fact:     hook files in ~/.omp/agent/hooks/pre/ load in every session unless extensions are disabled
	// Fails if: omp stopped looking in that directory: the probe records nothing; or --no-extensions still loaded it: the probe records the call
	// Control:  the --no-extensions run answers the call (exit 0, its tool result present), so an empty probe means the hook didn't load
	test(
		"omp must load hook files from ~/.omp/agent/hooks/pre unless extensions are disabled",
		async () => {
			const turns = [[{ id: "call-567", name: "bash", arguments: { command: "printf 'aca-%s' 567" } }]];
			const loaded = await runOmp({ hooks: { "probe.ts": PROBE_HOOK }, turns });
			expect(resultOf(loaded, "call-567")).toContain("aca-567");
			expect(probeOf(loaded, "call-567").toolName).toBe("bash");

			const disabled = await runOmp({ hooks: { "probe.ts": PROBE_HOOK }, turns, args: ["--no-extensions"] });
			expect(resultOf(disabled, "call-567")).toContain("aca-567");
			expect(disabled.probe).toStrictEqual([]);
		},
		testTimeout(2),
	);
});

describe("omp tool inputs", () => {
	const files = { "a.txt": "alpha\n", "sub/s.txt": "alpha\n" };

	// Fact:     bash takes command; read takes path; write takes path and content; grep takes pattern and optional path; glob takes optional path
	// Fails if: omp renamed a field (say path to file_path): the hook's name would come back as a validation error, or the Claude Code name would run
	// Scope:    wrongly typed values are not checked: omp 19.5 coerces them (content 1 reaches the hook as "1")
	test(
		"omp tools must name their inputs command, path, content and pattern",
		async () => {
			const run = await runOmp({
				files,
				turns: [
					[
						{ id: "bash", name: "bash", arguments: { command: "printf 'aca-%s' bash" } },
						{ id: "read", name: "read", arguments: { path: "a.txt" } },
						{ id: "write", name: "write", arguments: { path: "w.txt", content: "x" } },
						{ id: "grep", name: "grep", arguments: { pattern: "alph" } },
						{ id: "grep-path", name: "grep", arguments: { pattern: "alph", path: "sub" } },
						{ id: "glob", name: "glob", arguments: {} },
						{ id: "glob-path", name: "glob", arguments: { path: "sub/*" } },
						{ id: "bash-cmd", name: "bash", arguments: { cmd: "printf x" } },
						{ id: "read-file_path", name: "read", arguments: { file_path: "a.txt" } },
						{ id: "write-file_path", name: "write", arguments: { file_path: "w2.txt", content: "x" } },
						{ id: "grep-regex", name: "grep", arguments: { regex: "alph" } },
					],
				],
			});
			expect(resultOf(run, "bash")).toContain("aca-bash");
			expect(resultOf(run, "read")).toContain("alpha");
			expect(resultOf(run, "write")).not.toMatch(/Validation failed/);
			expect(run.files.get("w.txt")).toBe("x");
			expect(resultOf(run, "grep")).toContain("a.txt");
			expect(resultOf(run, "grep-path")).toContain("s.txt");
			expect(resultOf(run, "grep-path")).not.toContain("a.txt");
			expect(resultOf(run, "glob")).toContain("a.txt");
			expect(resultOf(run, "glob-path")).toContain("s.txt");
			expect(resultOf(run, "glob-path")).not.toContain("a.txt");

			expect(resultOf(run, "bash-cmd")).toMatch(validationError("bash", "command"));
			expect(resultOf(run, "read-file_path")).toMatch(validationError("read", "path"));
			expect(resultOf(run, "write-file_path")).toMatch(validationError("write", "path"));
			expect(run.files.has("w2.txt")).toBe(false);
			expect(resultOf(run, "grep-regex")).toMatch(validationError("grep", "pattern"));
		},
		testTimeout(1),
	);

	// Fact:     bash has no cwd input: a cwd field is ignored and the command runs in the session cwd (omp 19.3.0 changelog: "The `bash` tool and eval `sh` helper no longer accept `cwd`")
	// Fails if: omp honoured cwd again: pwd would print the sub directory
	// Control:  the same call without cwd prints the session cwd
	test(
		"omp bash must run in the session cwd whatever cwd field it is sent",
		async () => {
			const run = await runOmp({
				files,
				turns: [
					[{ id: "pwd-sub", name: "bash", arguments: { command: "pwd", cwd: "sub" } }],
					[{ id: "pwd-usr", name: "bash", arguments: { command: "pwd", cwd: "/usr" } }],
					[{ id: "pwd", name: "bash", arguments: { command: "pwd" } }],
				],
			});
			const firstLine = (id: string): unknown => realPath(resultOf(run, id).split("\n")[0]);
			expect(firstLine("pwd")).toBe(realPath(run.work));
			expect(firstLine("pwd-sub")).toBe(realPath(run.work));
			expect(firstLine("pwd-usr")).toBe(realPath(run.work));
		},
		testTimeout(1),
	);

	// Fact:     eval takes language py or js and code
	// Fails if: omp renamed code or language, or dropped a runtime: a cell would come back as a validation error, or rb would run
	test(
		"omp eval must take language py or js and code",
		async () => {
			const run = await runOmp({
				turns: [
					[
						{ id: "py", name: "eval", arguments: { language: "py", code: "print('aca-' + 'py')" } },
						{ id: "js", name: "eval", arguments: { language: "js", code: "console.log('aca-' + 'js')" } },
						{ id: "rb", name: "eval", arguments: { language: "rb", code: "1" } },
						{ id: "source", name: "eval", arguments: { language: "py", source: "1" } },
					],
				],
			});
			expect(resultOf(run, "py")).toContain("aca-py");
			expect(resultOf(run, "js")).toContain("aca-js");
			expect(resultOf(run, "rb")).toMatch(validationError("eval", "language"));
			expect(resultOf(run, "source")).toMatch(validationError("eval", "code"));
		},
		testTimeout(1),
	);
});

describe("omp edits", () => {
	const files = { "a.txt": "alpha\n", "b.txt": "beta\n" };

	// Fact:     edit events carry the target as path, or the hashline patch targets as paths
	// Scope:    hashline mode is set in the config, as in real hashline use (19.5's default is sloppy; omp 19.5.1
	//           extracts the targets of a hashline-shaped payload in sloppy mode too); replace mode stands for the modes
	//           that send path natively. Sloppy-mode payloads are the next test's.
	// Fails if: omp stopped extracting hashline targets, or renamed replace's path: the hook would see no target
	test(
		"omp edit events must carry the target as path, or hashline patch targets as paths",
		async () => {
			const hashline = await runOmp({
				files,
				hooks: { "probe.ts": PROBE_HOOK },
				settings: "edit:\n  mode: hashline\n",
				turns: [
					[
						{ id: "two", name: "edit", arguments: { input: "[a.txt#0000]\nPUT 1.=1:\n+x\n[b.txt#0000]\nPUT 1.=1:\n+y\n" } },
						{ id: "one", name: "edit", arguments: { input: "[a.txt#0000]\nPUT 1.=1:\n+x\n" } },
					],
				],
			});
			// A made-up tag: omp rejects the edit after the hook has seen it.
			resultOf(hashline, "two");
			resultOf(hashline, "one");
			expect(probeOf(hashline, "two").input.paths).toStrictEqual(["a.txt", "b.txt"]);
			expect(probeOf(hashline, "one").input.path).toBe("a.txt");

			const replace = await runOmp({
				files,
				hooks: { "probe.ts": PROBE_HOOK },
				settings: "edit:\n  mode: replace\n",
				turns: [[{ id: "replace", name: "edit", arguments: { path: "a.txt", old_string: "alpha", new_string: "omega" } }]],
			});
			resultOf(replace, "replace");
			expect(replace.files.get("a.txt")).toBe("omega\n");
			expect(probeOf(replace, "replace").input.path).toBe("a.txt");
		},
		testTimeout(2),
	);

	// Fact:     a sloppy-mode edit (omp 19.5 default) names each target as a column-zero @@:open PATH line, PATH bare or
	//           JSON-quoted; a line starting with a backslash is content; a payload whose first line is not such a
	//           header is another form
	// Relied on by: src/omp.rs sloppy_paths, which the edit translation falls back to because the event has no path or paths
	// Scope:    default settings
	// Fails if: an indented header opened a file, a backslash row opened d.txt, or the apply-patch payload were read as
	//           sloppy: the file contents below would differ
	test(
		"omp sloppy edits must open each column-zero @@:open target and treat other rows as content or another form",
		async () => {
			const run = await runOmp({
				files: {
					"a.txt": "alpha\n",
					"b c.txt": "bravo\n",
					"c.txt": "gamma\n",
					"d.txt": "delta\n",
					"e.txt": "echo\n",
					"f.txt": "foxtrot\n",
					"g.txt": "golf\n",
					"h.txt": "hotel\n",
					"i j.txt": "india\n",
				},
				hooks: { "probe.ts": PROBE_HOOK },
				turns: [
					[
						{
							id: "headers",
							name: "edit",
							arguments: {
								input: '@@:open a.txt\n@@:find\nalpha\n@@:rep\nalpha-edited\n@@:open "b c.txt"\n@@:find\nbravo\n@@:rep\nbravo-edited\n',
							},
						},
						{
							id: "indented",
							name: "edit",
							arguments: { input: '@@:open h.txt\n@@:find\nhotel\n@@:rep\nhotel-edited\n  @@:open "i j.txt"\n' },
						},
					],
					[{ id: "backslash", name: "edit", arguments: { input: "@@:open c.txt\n@@:find\ngamma\n@@:after\n\\@@:open d.txt\n" } }],
					[
						{
							id: "apply-patch",
							name: "edit",
							arguments: { input: "*** Begin Patch\n*** Update File: e.txt\n@@\n-echo\n+echo-edited\n*** End Patch\n" },
						},
						{
							id: "late-header",
							name: "edit",
							arguments: {
								input:
									"*** Begin Patch\n*** Update File: g.txt\n@@\n-golf\n+golf-edited\n*** End Patch\n@@:open f.txt\n@@:find\nfoxtrot\n@@:rep\nfoxtrot-edited\n",
							},
						},
					],
				],
			});

			resultOf(run, "headers");
			expect(run.files.get("a.txt")).toBe("alpha-edited\n");
			expect(run.files.get("b c.txt")).toBe("bravo-edited\n");
			expect(Object.keys(probeOf(run, "headers").input)).toStrictEqual(["input"]);

			resultOf(run, "indented");
			expect(run.files.get("h.txt")).toBe('hotel-edited\n  @@:open "i j.txt"\n');
			expect(run.files.get("i j.txt")).toBe("india\n");

			resultOf(run, "backslash");
			expect(run.files.get("c.txt")).toBe("gamma\n@@:open d.txt\n");
			expect(run.files.get("d.txt")).toBe("delta\n");

			resultOf(run, "apply-patch");
			expect(run.files.get("e.txt")).toBe("echo-edited\n");
			expect(Object.keys(probeOf(run, "apply-patch").input)).toStrictEqual(["input"]);
			resultOf(run, "late-header");
			expect(run.files.get("f.txt")).toBe("foxtrot\n");
		},
		testTimeout(1),
	);
});

describe("omp python eval", () => {
	const py = (id: string, code: string) => ({ id, name: "eval", arguments: { language: "py", code } });

	// Fact:     a Python cell runs !cmd and var = !cmd lines as shell, %magic lines through omp's magic of that name, and a %%magic cell through the cell magic of that name
	// Fails if: omp passed these lines to Python unchanged: a SyntaxError instead of the shell's or magic's output
	test(
		"omp python cells must run !cmd as shell and %name as the omp magic",
		async () => {
			const run = await runOmp({
				turns: [
					[
						py("shell-var", "x = !printf 'aca-%s' shell\nprint(x)"),
						py("shell", "!printf 'aca-%s' bang"),
						py("line-magic", "import os\nos.environ['ACA_OMP_PROBE'] = 'v-' + str(6 * 7)\nv = %env ACA_OMP_PROBE\nprint('got-' + v)"),
						py("cell-magic", "%%bash\nprintf 'aca-%s' cell"),
					],
				],
			});
			expect(resultOf(run, "shell-var")).toContain("aca-shell");
			expect(resultOf(run, "shell")).toContain("aca-bang");
			expect(resultOf(run, "line-magic")).toContain("got-v-42");
			expect(resultOf(run, "cell-magic")).toContain("aca-cell");
		},
		testTimeout(1),
	);

	// Fact:     omp's magics are exactly the set src/omp.rs handles: line env, set_env, load, run, cd, pwd, ls, pip, time, timeit, who, whos, reset; cell bash, capture, timeit, writefile
	// Fails if: omp added a magic (say %cat) that the hook would only check by name: the registry would differ
	// Control:  %cat, a magic omp doesn't have, fails as unknown
	test(
		"omp must define exactly the magics the hook translates",
		async () => {
			const run = await runOmp({
				turns: [
					[
						py(
							"registry",
							"import json\ng = __omp_magic.__globals__\nprint('magics=' + json.dumps({'line': sorted(g['_LINE_MAGICS']), 'cell': sorted(g['_CELL_MAGICS'])}))",
						),
						py("cat", "%cat a.txt"),
					],
				],
			});
			const line = resultOf(run, "registry")
				.split("\n")
				.find((l) => l.startsWith("magics="));
			expect(line).toBeString();
			expect(JSON.parse((line as string).slice("magics=".length))).toStrictEqual({
				line: ["cd", "env", "load", "ls", "pip", "pwd", "reset", "run", "set_env", "time", "timeit", "who", "whos"],
				cell: ["bash", "capture", "timeit", "writefile"],
			});
			expect(resultOf(run, "cat")).toMatch(/UsageError: Line magic function .%cat. not found/);
		},
		testTimeout(1),
	);

	// Fact:     %env with no arguments returns every environment variable, and %env NAME returns that variable
	// Fails if: %env only set variables, or read a snapshot from before the cell: the probe variable would be missing
	test(
		"omp %env must return environment variables",
		async () => {
			const run = await runOmp({
				turns: [
					[
						py(
							"env",
							"import os\nos.environ['ACA_OMP_PROBE'] = 'v-' + str(6 * 7)\nall_vars = %env\none = %env ACA_OMP_PROBE\nprint('all-' + str(all_vars.get('ACA_OMP_PROBE') == 'v-42').lower(), 'one-' + str(one == 'v-42').lower())",
						),
					],
				],
			});
			expect(resultOf(run, "env")).toContain("all-true");
			expect(resultOf(run, "env")).toContain("one-true");
		},
		testTimeout(1),
	);
});
