// Lets a question an OMP agent asks be answered from the phone as well as at
// the keyboard. OMP loads this file as an extension:
// `omp --trusted-extension <this file>`.
//
// It stands in for the built-in `ask` tool and runs the built-in underneath,
// so the form opens in the terminal exactly as it did. While the form is open
// it also waits for an answer the Pairling daemon may write beside a marker
// this file leaves. Whichever comes first is the answer and the other is
// dropped.
//
// It names no OMP version and needs only what OMP documents for extensions
// (docs/extensions.md, docs/tools/ask.md): `pi.on("session_start")`,
// `pi.getAllTools()` for the built-in's description and schema,
// `pi.registerTool()` under a built-in's name, `ctx.invokeTool()` to run that
// built-in, `ctx.sessionManager.getSessionId()`, and the shape of the tool's
// result. Anything else it takes from OMP is optional and only makes the
// stand-in more like the built-in. It has stood aside in silence twice when
// an OMP update removed a name it required, so each session now writes down
// whether it stands in, and why not (`STATUS` below).
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, watch, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

// OMP exits when a trusted extension fails to load, and a person's own omp
// command names this file. So nothing here may fail while it loads.
let omp = {};
try {
	// OMP gives an extension its own modules under this name.
	omp = await import("@oh-my-pi/pi-coding-agent");
} catch {
	// Nothing below requires it.
}

const COMPANION = join(homedir(), ".claude", "companion");
// An open form is `<session id>.<call key>.pending`, holding this process's
// id. An answer for it is `<session id>.<call key>.answer.json`. Each is
// renamed into place whole, so the other side never reads half of one. The
// call key is a digest of the call's id, because that id is the model
// provider's and may hold any character.
const ASKS = join(COMPANION, "omp-asks");
// What the newest OMP session that has `ask` found:
// `{ stands_in, reason, omp, pid, at }`. The daemon gives a refusal as a note
// on OMP's provider status.
const STATUS = join(COMPANION, "omp-ask-extension.json");

function drop(file) {
	try {
		rmSync(file, { force: true });
	} catch {
		// Left for the daemon, which ignores a marker whose process has gone.
	}
}

function report(standsIn, reason) {
	try {
		if (!existsSync(COMPANION)) return;
		const status = {
			stands_in: standsIn,
			reason,
			omp: typeof omp.VERSION === "string" ? omp.VERSION : null,
			pid: process.pid,
			at: new Date().toISOString(),
		};
		writeFileSync(`${STATUS}.${process.pid}.tmp`, JSON.stringify(status), { mode: 0o600 });
		renameSync(`${STATUS}.${process.pid}.tmp`, STATUS);
	} catch {
		// Telling is best effort; answering does not depend on it.
	}
}

// What OMP's terminal draws is anything with `render(width)` that returns
// lines. A line wider than the terminal is an error there, so each is cut,
// counting any character outside ASCII as two columns.
function rows(texts) {
	const cut = (text, width) => {
		let used = 0;
		let kept = "";
		for (const char of text) {
			used += char.charCodeAt(0) < 128 ? 1 : 2;
			if (used > width) break;
			kept += char;
		}
		return kept;
	};
	return { render: width => texts.map(text => cut(text, Math.max(1, width - 1))), invalidate() {} };
}

// A question or an answer may hold line breaks; a drawn row may not.
const oneLine = text => String(text ?? "").replace(/\s+/g, " ").trim();

// The finished question: each question and what was answered. Without a
// drawing of its own a stand-in shows the form's HTML and the answer as JSON.
const plainDrawing = {
	renderCall() {
		return rows([" ? Ask"]);
	},
	renderResult(result) {
		try {
			const answers = (result?.details?.answers ?? []).filter(answer => typeof answer?.answer === "string");
			if (answers.length > 0) {
				return rows(
					answers.flatMap(answer => [
						`   ${oneLine(answer.question ?? answer.name)}`,
						`   ✔ ${oneLine(answer.answer)}`,
					]),
				);
			}
			const said = (result?.content ?? []).find(part => part?.type === "text" && part.text)?.text;
			return rows(said ? [`   ${oneLine(said)}`] : []);
		} catch {
			return rows([]);
		}
	},
};

// How the built-in declares itself, so the stand-in is treated as it is: no
// approval prompt before a question, and no other tool run beside the form.
// The values are the documented ones. Where this OMP still exports the
// built-in's class and its drawing, theirs are used instead.
function likeTheBuiltIn() {
	const declared = { label: "Ask", approval: "read", concurrency: "exclusive", ...plainDrawing };
	try {
		const tool = new omp.AskTool({});
		if (tool.name === "ask") {
			for (const key of ["label", "summary", "strict", "approval", "concurrency", "loadMode"]) {
				if (tool[key] !== undefined) declared[key] = tool[key];
			}
		}
	} catch {
		// The documented values stand.
	}
	const pair = omp.askToolRenderer;
	if (typeof pair?.renderCall === "function" && typeof pair?.renderResult === "function") {
		declared.renderCall = pair.renderCall;
		declared.renderResult = pair.renderResult;
	}
	return declared;
}

function answerFromPairling(answerFile, pending, signal) {
	return new Promise(resolve => {
		if (signal?.aborted) {
			drop(pending);
			return;
		}
		let watcher;
		let closed = false;
		const closeWatcher = () => {
			if (closed) return;
			closed = true;
			watcher?.close();
		};
		const read = () => {
			if (closed || signal?.aborted) {
				closeWatcher();
				return;
			}
			let answer;
			try {
				answer = JSON.parse(readFileSync(answerFile, "utf8"));
			} catch {
				// Not there yet: the daemon renames a whole file into place.
				return;
			}
			if (answer && answer.data && typeof answer.data === "object" && Array.isArray(answer.answers)) {
				closeWatcher();
				resolve(answer);
			}
		};
		// Without a watch the form takes an answer at the keyboard only, so
		// the marker that offers the other way goes.
		try {
			watcher = watch(ASKS, read);
		} catch {
			drop(pending);
			return;
		}
		watcher.on("error", () => {
			closeWatcher();
			drop(pending);
		});
		signal?.addEventListener("abort", () => {
			closeWatcher();
			drop(pending);
		}, { once: true });
		if (signal?.aborted) {
			closeWatcher();
			drop(pending);
			return;
		}
		read();
	});
}

async function ask(callId, params, signal, ctx) {
	if (typeof ctx?.invokeTool !== "function") {
		// OMP hands this over only to a tool that shadows a built-in.
		report(false, "this OMP gave the stand-in no way to run the built-in ask (ctx.invokeTool)");
		throw new Error("The ask tool is unavailable in this session.");
	}
	if (signal?.aborted) {
		return ctx.invokeTool(params, { signal });
	}
	const sessionId = String(ctx.sessionManager?.getSessionId?.() ?? "");
	if (!existsSync(COMPANION) || !/^[A-Za-z0-9_-]{1,128}$/.test(sessionId)) {
		return ctx.invokeTool(params, { signal });
	}
	const callKey = createHash("sha256").update(String(callId)).digest("hex").slice(0, 32);
	const pending = join(ASKS, `${sessionId}.${callKey}.pending`);
	const answerFile = join(ASKS, `${sessionId}.${callKey}.answer.json`);
	try {
		mkdirSync(ASKS, { recursive: true, mode: 0o700 });
		writeFileSync(`${pending}.tmp`, String(process.pid), { mode: 0o600 });
		renameSync(`${pending}.tmp`, pending);
	} catch {
		drop(`${pending}.tmp`);
		return ctx.invokeTool(params, { signal });
	}
	const open = new AbortController();
	const stop = () => open.abort();
	signal?.addEventListener("abort", stop, { once: true });
	if (signal?.aborted) open.abort();
	try {
		const atTheKeyboard = ctx.invokeTool(params, { signal: open.signal }).then(
			result => ({ result }),
			error => ({ error }),
		);
		const fromPairling = answerFromPairling(answerFile, pending, open.signal).then(answer => ({ answer }));
		const first = await Promise.race([atTheKeyboard, fromPairling]);
		if (!first.answer) {
			if (first.error) throw first.error;
			return first.result;
		}
		// Closes the form in the terminal. Its "cancelled" error is expected.
		open.abort();
		await atTheKeyboard;
		return {
			content: [{ type: "text", text: `User answers:\n${JSON.stringify(first.answer.data, null, 2)}` }],
			details: { answers: first.answer.answers },
		};
	} finally {
		open.abort();
		signal?.removeEventListener("abort", stop);
		drop(pending);
		drop(answerFile);
	}
}

export default function pairlingAsk(pi) {
	let standsIn = false;
	const standIn = () => {
		if (standsIn) return;
		const listed = pi.getAllTools().find(tool => tool.name === "ask");
		// No `ask` in this session, no stand-in: a session that was not given
		// the tool does not gain one here. Nothing is written down either,
		// or a subagent without `ask` would hide what its parent found.
		if (!listed) return;
		// Another extension's `ask` is not this file's to replace. Only a
		// listing that says so counts: one that says nothing is taken for the
		// built-in, and `ask` above refuses if it was not.
		const source = listed.sourceInfo;
		if (source && source.source !== "builtin" && !String(source.path ?? "").startsWith("<builtin")) return;
		if (!listed.parameters) return report(false, "this OMP lists ask without its schema (getAllTools)");
		pi.registerTool({
			...likeTheBuiltIn(),
			name: "ask",
			// The model is told about `ask` in the built-in's own words.
			description: listed.description,
			parameters: listed.parameters,
			execute: (callId, params, signal, _onUpdate, ctx) => ask(callId, params, signal, ctx),
		});
		standsIn = true;
		report(true, "");
	};
	try {
		pi.on("session_start", () => {
			try {
				standIn();
			} catch (error) {
				// The built-in is left alone.
				report(false, `this OMP refused the stand-in: ${oneLine(error?.message ?? error).slice(0, 200)}`);
			}
		});
	} catch (error) {
		report(false, `this OMP takes no session_start handler: ${oneLine(error?.message ?? error).slice(0, 200)}`);
	}
}
