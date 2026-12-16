// Lets an OMP session cooperate with Pairling from the phone as well as at the
// keyboard. OMP loads this file as an extension:
// `omp --trusted-extension <this file>`.
//
// 1. Stands in for the built-in `ask` tool and runs the built-in underneath, so
//    the form opens in the terminal while also accepting an answer written by
//    the Pairling daemon beside a `.pending` marker.
// 2. Publishes the session's live command catalog (`pi.getCommands()`), active
//    model, available models, and thinking level so Pairling never hardcodes an
//    OMP version or misses extension commands and skills.
// 3. Serves `/btw` side questions (`ctx.runEphemeralTurn`), follow-ups, cancel,
//    `<inject>` steering (`pi.sendUserMessage`), branch-to-chat, and direct
//    model/effort/name updates inside the live OMP process, writing canonical
//    `btw-history/entry-<id>.json` files that OMP's own `/btw` overlay reads.
import { createHash, randomBytes } from "node:crypto";
import {
	appendFileSync,
	existsSync,
	mkdirSync,
	readdirSync,
	readFileSync,
	renameSync,
	rmSync,
	watch,
	writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

// OMP exits when a trusted extension fails to load, and a person's own omp
// command names this file. Nothing here may fail while it loads.
let omp = {};
try {
	omp = await import("@oh-my-pi/pi-coding-agent");
} catch {
	// Nothing below requires it.
}

const COMPANION = join(homedir(), ".claude", "companion");
const ASKS = join(COMPANION, "omp-asks");
const STATUS = join(COMPANION, "omp-ask-extension.json");
const SESSIONS_DIR = join(COMPANION, "omp-sessions");
const COMMANDS_DIR = join(COMPANION, "omp-commands");
const BTW_MAILBOX_ROOT = join(COMPANION, "omp-btw");
const LIVE_PARTIALS_DIR = join(COMPANION, "omp-live");
const LIVE_PARTIALS_MAX_BYTES = 256 * 1024;
const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;

function drop(file) {
	try {
		rmSync(file, { force: true });
	} catch {
		// Left for the daemon, which ignores a marker whose process has gone.
	}
}

function atomicWriteJson(filePath, payload) {
	mkdirSync(dirname(filePath), { recursive: true, mode: 0o700 });
	const tmp = `${filePath}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
	try {
		writeFileSync(tmp, JSON.stringify(payload), { mode: 0o600 });
		renameSync(tmp, filePath);
	} catch (err) {
		drop(tmp);
		throw err;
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

const oneLine = text => String(text ?? "").replace(/\s+/g, " ").trim();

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
				return;
			}
			if (answer && answer.data && typeof answer.data === "object" && Array.isArray(answer.answers)) {
				closeWatcher();
				resolve(answer);
			}
		};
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

// --- Live Command & Model Introspection ---

function collectModels(ctx) {
	const raw =
		(typeof ctx?.modelRegistry?.getAvailable === "function" ? ctx.modelRegistry.getAvailable() : null) ??
		(typeof ctx?.models?.list === "function" ? ctx.models.list() : null) ??
		[];
	if (!Array.isArray(raw)) return [];
	const out = [];
	const seen = new Set();
	for (const item of raw) {
		if (!item || typeof item !== "object") continue;
		const id = String(item.id ?? "").trim();
		const provider = String(item.provider ?? "").trim();
		if (!id) continue;
		const key = provider ? `${provider}/${id}` : id;
		if (seen.has(key)) continue;
		seen.add(key);
		out.push({
			id: id.slice(0, 160),
			provider: provider.slice(0, 80),
			qualified_id: key.slice(0, 240),
			name: String(item.name ?? id).trim().slice(0, 200),
		});
		if (out.length >= 120) break;
	}
	return out;
}

function collectCommands(pi) {
	if (typeof pi?.getCommands !== "function") return [];
	let raw;
	try {
		raw = pi.getCommands();
	} catch {
		return [];
	}
	if (!Array.isArray(raw)) return [];
	const out = [];
	for (const item of raw) {
		if (!item || typeof item !== "object") continue;
		const name = String(item.name ?? "").trim();
		if (!name) continue;
		out.push({
			name: name.slice(0, 160),
			description: String(item.description ?? "").trim().slice(0, 600),
			source: String(item.source ?? "extension").trim().slice(0, 64),
			location: item.location ? String(item.location).trim().slice(0, 64) : null,
			path: item.path ? String(item.path).trim().slice(0, 1024) : null,
		});
		if (out.length >= 1024) break;
	}
	return out;
}

function publishSessionSnapshot(pi, ctx) {
	try {
		if (!existsSync(COMPANION)) return;
		const sessionId = String(ctx?.sessionManager?.getSessionId?.() ?? "");
		if (!SAFE_ID_RE.test(sessionId)) return;
		const commands = collectCommands(pi);
		const models = collectModels(ctx);
		const currentModel = ctx?.model
			? {
					id: String(ctx.model.id ?? "").slice(0, 160),
					provider: String(ctx.model.provider ?? "").slice(0, 80),
					name: String(ctx.model.name ?? ctx.model.id ?? "").slice(0, 200),
				}
			: null;
		const thinkingLevel = typeof pi?.getThinkingLevel === "function" ? pi.getThinkingLevel() : null;
		const cwd = String(ctx?.sessionManager?.getCwd?.() ?? ctx?.cwd ?? "").slice(0, 1024) || null;
		const artifactsDir = String(ctx?.sessionManager?.getArtifactsDir?.() ?? "").slice(0, 1024) || null;
		const sessionFile = String(ctx?.sessionManager?.getSessionFile?.() ?? "").slice(0, 1024) || null;
		const ompVersion = typeof omp.VERSION === "string" ? omp.VERSION : null;
		const snapshot = {
			schema_version: 1,
			session_id: sessionId,
			pid: process.pid,
			omp_version: ompVersion,
			cwd,
			artifacts_dir: artifactsDir,
			session_file: sessionFile,
			btw_supported: typeof ctx?.runEphemeralTurn === "function",
			current_model: currentModel,
			thinking_level: typeof thinkingLevel === "string" ? thinkingLevel : null,
			models,
			commands,
			updated_at: new Date().toISOString(),
		};
		atomicWriteJson(join(SESSIONS_DIR, `${sessionId}.json`), snapshot);
		if (commands.length > 0 || models.length > 0) {
			atomicWriteJson(join(COMMANDS_DIR, "latest.json"), {
				schema_version: 1,
				omp_version: ompVersion,
				cwd,
				commands,
				models,
				updated_at: snapshot.updated_at,
			});
		}
	} catch {
		// Snapshot publishing is best effort.
	}
}

// --- Native /btw & Session Control Mailbox ---

function buildBtwPrompt(question, injectEnabled) {
	const header =
		"The user is asking a side question (/btw) alongside the main coding session. " +
		"Answer concisely and directly using the conversation context so far without modifying the main task.";
	const injectRule = injectEnabled
		? "\nIf the user asks for a prompt or instruction to send to the main session, wrap the exact ready-to-send prompt inside <inject>...</inject> tags."
		: "";
	return `${header}${injectRule}\n\nSide question:\n${question}`;
}

function extractInjectBlock(answer) {
	const text = String(answer ?? "");
	const closeTag = "</inject>";
	const openTag = "<inject>";
	const closeIdx = text.lastIndexOf(closeTag);
	if (closeIdx === -1) return null;
	const openIdx = text.lastIndexOf(openTag, closeIdx - openTag.length);
	if (openIdx === -1) return null;
	const extracted = text.slice(openIdx + openTag.length, closeIdx).trim();
	return extracted || null;
}

function latestExchange(record) {
	const followUps = Array.isArray(record?.followUps) ? record.followUps : [];
	return followUps.length > 0 ? followUps[followUps.length - 1] : record;
}

function updateLatestExchange(record, patch) {
	const followUps = Array.isArray(record?.followUps) ? record.followUps : [];
	if (followUps.length > 0) {
		return {
			...record,
			followUps: [...followUps.slice(0, -1), { ...followUps[followUps.length - 1], ...patch }],
		};
	}
	return { ...record, ...patch };
}

// OMP's btw-history validator rejects unknown properties ("+": "reject"), so
// sanitize canonical records strictly to OMP's exact schema.
function canonicalBtwTurn(turn) {
	const out = {
		question: String(turn.question ?? ""),
		answer: String(turn.answer ?? ""),
		status: String(turn.status ?? "complete"),
		createdAt: Number(turn.createdAt ?? Date.now()),
		updatedAt: Number(turn.updatedAt ?? Date.now()),
	};
	if (Array.isArray(turn.images) && turn.images.length > 0) {
		out.images = turn.images;
	}
	if (typeof turn.error === "string" && turn.error) {
		out.error = turn.error;
	}
	return out;
}

function canonicalBtwRecord(record) {
	const out = {
		...canonicalBtwTurn(record),
		id: String(record.id),
		leafId: typeof record.leafId === "string" && record.leafId ? record.leafId : null,
	};
	if (Array.isArray(record.followUps) && record.followUps.length > 0) {
		out.followUps = record.followUps.map(canonicalBtwTurn);
	}
	return out;
}

async function resolveBtwHistoryDir(ctx) {
	try {
		await ctx.sessionManager?.ensureOnDisk?.();
	} catch {
		// Ephemeral --no-session runs have no on-disk directory.
	}
	const artifactsDir = ctx.sessionManager?.getArtifactsDir?.();
	if (typeof artifactsDir === "string" && artifactsDir) {
		return join(artifactsDir, "btw-history");
	}
	const sessionFile = ctx.sessionManager?.getSessionFile?.();
	if (typeof sessionFile === "string" && sessionFile.endsWith(".jsonl")) {
		return join(sessionFile.slice(0, -6), "btw-history");
	}
	return null;
}

function readBtwRecord(historyDir, recordId) {
	if (!historyDir || !SAFE_ID_RE.test(String(recordId ?? ""))) return null;
	const file = join(historyDir, `entry-${recordId}.json`);
	try {
		return canonicalBtwRecord(JSON.parse(readFileSync(file, "utf8")));
	} catch {
		return null;
	}
}

function writeBtwRecord(historyDir, mailboxDir, record) {
	const clean = canonicalBtwRecord(record);
	if (historyDir) {
		atomicWriteJson(join(historyDir, `entry-${clean.id}.json`), clean);
	}
	if (mailboxDir) {
		atomicWriteJson(join(mailboxDir, `record-${clean.id}.json`), clean);
	}
	return clean;
}

function appendBtwStreamEvent(mailboxDir, recordId, payload) {
	if (!mailboxDir || !SAFE_ID_RE.test(String(recordId ?? ""))) return;
	try {
		appendFileSync(join(mailboxDir, `stream-${recordId}.jsonl`), `${JSON.stringify(payload)}\n`, {
			mode: 0o600,
		});
	} catch {
		// Stream file is supplementary to record-<id>.json and entry-<id>.json.
	}
}

function buildEphemeralHistory(record, model) {
	const turns = [record, ...(Array.isArray(record.followUps) ? record.followUps : [])];
	const completed = turns.filter(item => item.status === "complete" && item.answer);
	const messages = [];
	for (const item of completed) {
		messages.push({
			role: "user",
			content: [{ type: "text", text: buildBtwPrompt(item.question, true) }],
			attribution: "agent",
			timestamp: item.createdAt,
		});
		messages.push({
			role: "assistant",
			content: [{ type: "text", text: item.answer }],
			api: model?.api ?? "messages",
			provider: model?.provider ?? "anthropic",
			model: model?.id ?? "unknown",
			usage: {
				input: 0,
				output: 0,
				cacheRead: 0,
				cacheWrite: 0,
				totalTokens: 0,
				cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
			},
			stopReason: "stop",
			timestamp: item.updatedAt,
		});
	}
	return messages;
}

function createBtwMailboxController(pi) {
	let watcher = null;
	let pollTimer = null;
	let activeCtx = null;
	let activeSessionId = "";
	let mailboxDir = "";
	let readyFile = "";
	let draining = false;
	let drainQueued = false;
	let inFlight = null; // { record, abortController, historyDir }

	const close = () => {
		if (pollTimer) {
			clearInterval(pollTimer);
			pollTimer = null;
		}
		if (watcher) {
			try {
				watcher.close();
			} catch {}
			watcher = null;
		}
		if (inFlight) {
			try {
				inFlight.abortController.abort();
			} catch {}
			inFlight = null;
		}
		if (readyFile) {
			drop(readyFile);
			readyFile = "";
		}
		activeCtx = null;
		activeSessionId = "";
		mailboxDir = "";
		drainQueued = false;
	};

	const startBtwTurn = (ctx, historyDir, record, question, historyMessages, turnIndex) => {
		const abortController = new AbortController();
		const state = { record, abortController, historyDir };
		inFlight = state;
		let lastPersistAt = 0;

		appendBtwStreamEvent(mailboxDir, record.id, {
			type: "record",
			record,
			ts: Date.now(),
		});

		void (async () => {
			try {
				const result = await ctx.runEphemeralTurn({
					promptText: buildBtwPrompt(question, true),
					history: historyMessages,
					conversationKey: `btw:${record.id}:${turnIndex}`,
					replyMaxBytes: Number.POSITIVE_INFINITY,
					purpose: "btw",
					onTextDelta: delta => {
						if (inFlight !== state || abortController.signal.aborted) return;
						const current = latestExchange(state.record);
						if (current.status !== "running") return;
						const now = Date.now();
						const nextAnswer = `${current.answer}${delta}`;
						state.record = updateLatestExchange(state.record, {
							answer: nextAnswer,
							updatedAt: now,
						});
						appendBtwStreamEvent(mailboxDir, state.record.id, {
							type: "delta",
							recordId: state.record.id,
							followUpIndex: turnIndex > 0 ? turnIndex - 1 : null,
							record_id: state.record.id,
							turn_index: turnIndex,
							delta,
							answer: nextAnswer,
							ts: now,
						});
						if (now - lastPersistAt >= 200) {
							lastPersistAt = now;
							try {
								writeBtwRecord(historyDir, mailboxDir, state.record);
							} catch {}
						}
					},
					signal: abortController.signal,
				});
				if (inFlight !== state) return;
				const finalText =
					typeof result?.replyText === "string" && result.replyText
						? result.replyText
						: latestExchange(state.record).answer;
				state.record = updateLatestExchange(state.record, {
					answer: finalText,
					status: "complete",
					updatedAt: Date.now(),
				});
			} catch (err) {
				if (inFlight !== state) return;
				const aborted = abortController.signal.aborted;
				state.record = updateLatestExchange(state.record, {
					status: aborted ? "cancelled" : "error",
					updatedAt: Date.now(),
					...(aborted ? {} : { error: oneLine(err?.message ?? err).slice(0, 500) || "Side question failed" }),
				});
			} finally {
				if (inFlight === state) {
					inFlight = null;
				}
				try {
					const saved = writeBtwRecord(historyDir, mailboxDir, state.record);
					appendBtwStreamEvent(mailboxDir, saved.id, {
						type: "done",
						record: saved,
						ts: Date.now(),
					});
				} catch {}
			}
		})();
	};

	const handleRequest = async req => {
		const ctx = activeCtx;
		if (!ctx) {
			return { ok: false, error_code: "session_unavailable", message: "OMP session context is not active." };
		}
		const action = String(req?.action ?? "").trim();
		const historyDir = await resolveBtwHistoryDir(ctx);

		if (action === "ask") {
			const question = String(req?.question ?? "").trim();
			if (!question) {
				return { ok: false, error_code: "empty_question", message: "/btw requires a non-empty question." };
			}
			if (inFlight && latestExchange(inFlight.record).status === "running") {
				return {
					ok: false,
					error_code: "btw_busy",
					message: "A /btw question is still running. Cancel or wait for it first.",
					active_record_id: inFlight.record.id,
				};
			}
			if (!ctx.model) {
				return { ok: false, error_code: "no_model", message: "No active model is configured on this OMP session." };
			}
			const requestedId = String(req?.record_id ?? "").trim();
			const recordId = SAFE_ID_RE.test(requestedId) ? requestedId : randomBytes(8).toString("hex");
			const now = Date.now();
			const leafId = ctx.sessionManager?.getLeafId?.() ?? null;
			const record = writeBtwRecord(historyDir, mailboxDir, {
				id: recordId,
				leafId: typeof leafId === "string" ? leafId : null,
				question,
				answer: "",
				status: "running",
				createdAt: now,
				updatedAt: now,
			});
			startBtwTurn(ctx, historyDir, record, question, [], 0);
			return { ok: true, record };
		}

		if (action === "follow_up") {
			const recordId = String(req?.record_id ?? "").trim();
			const question = String(req?.question ?? "").trim();
			if (!SAFE_ID_RE.test(recordId)) {
				return { ok: false, error_code: "bad_record_id", message: "Invalid /btw thread identifier." };
			}
			if (!question) {
				return { ok: false, error_code: "empty_question", message: "Enter a follow-up question." };
			}
			if (inFlight && latestExchange(inFlight.record).status === "running") {
				return {
					ok: false,
					error_code: "btw_busy",
					message: "A /btw question is still running. Cancel or wait for it first.",
					active_record_id: inFlight.record.id,
				};
			}
			if (!ctx.model) {
				return { ok: false, error_code: "no_model", message: "No active model is configured on this OMP session." };
			}
			const existing =
				readBtwRecord(historyDir, recordId) ??
				readBtwRecord(mailboxDir, recordId) ??
				(() => {
					try {
						return canonicalBtwRecord(JSON.parse(readFileSync(join(mailboxDir, `record-${recordId}.json`), "utf8")));
					} catch {
						return null;
					}
				})();
			if (!existing) {
				return { ok: false, error_code: "not_found", message: `Unknown /btw thread: ${recordId}` };
			}
			const historyMessages = buildEphemeralHistory(existing, ctx.model);
			const now = Date.now();
			const followUps = [
				...(Array.isArray(existing.followUps) ? existing.followUps : []),
				{
					question,
					answer: "",
					status: "running",
					createdAt: now,
					updatedAt: now,
				},
			];
			const updated = writeBtwRecord(historyDir, mailboxDir, { ...existing, followUps });
			startBtwTurn(ctx, historyDir, updated, question, historyMessages, followUps.length);
			return { ok: true, record: updated };
		}

		if (action === "cancel") {
			const targetId = String(req?.record_id ?? "").trim();
			if (!inFlight || (targetId && inFlight.record.id !== targetId)) {
				return { ok: true, cancelled: false };
			}
			const current = inFlight;
			inFlight = null;
			current.record = updateLatestExchange(current.record, {
				status: "cancelled",
				updatedAt: Date.now(),
			});
			try {
				current.abortController.abort();
			} catch {}
			const saved = writeBtwRecord(current.historyDir, mailboxDir, current.record);
			appendBtwStreamEvent(mailboxDir, saved.id, { type: "done", record: saved, ts: Date.now() });
			return { ok: true, cancelled: true, record: saved };
		}

		if (action === "inject") {
			const recordId = String(req?.record_id ?? "").trim();
			const existing =
				(inFlight?.record.id === recordId ? inFlight.record : null) ??
				readBtwRecord(historyDir, recordId) ??
				(() => {
					try {
						return canonicalBtwRecord(JSON.parse(readFileSync(join(mailboxDir, `record-${recordId}.json`), "utf8")));
					} catch {
						return null;
					}
				})();
			if (!existing) {
				return { ok: false, error_code: "not_found", message: "Side conversation not found." };
			}
			const latest = latestExchange(existing);
			if (latest.status !== "complete") {
				return { ok: false, error_code: "not_ready", message: "Wait for the /btw answer to finish before injecting." };
			}
			const extracted = extractInjectBlock(latest.answer);
			if (!extracted) {
				return { ok: false, error_code: "no_inject_block", message: "This /btw answer has no <inject> prompt block." };
			}
			if (typeof pi?.sendUserMessage !== "function") {
				return { ok: false, error_code: "unsupported", message: "This OMP build does not expose sendUserMessage." };
			}
			const busy = typeof ctx.isIdle === "function" ? !ctx.isIdle() : false;
			await pi.sendUserMessage(extracted, {
				...(busy ? { deliverAs: "steer" } : {}),
				attribution: "user",
			});
			return { ok: true, injected: extracted, delivery: busy ? "steer" : "prompt" };
		}

		if (action === "branch") {
			const recordId = String(req?.record_id ?? "").trim();
			const existing =
				readBtwRecord(historyDir, recordId) ??
				(() => {
					try {
						return canonicalBtwRecord(JSON.parse(readFileSync(join(mailboxDir, `record-${recordId}.json`), "utf8")));
					} catch {
						return null;
					}
				})();
			if (!existing) {
				return { ok: false, error_code: "not_found", message: "Side conversation not found." };
			}
			if (Array.isArray(existing.followUps) && existing.followUps.length > 0) {
				return {
					ok: false,
					error_code: "multi_turn_branch_unsupported",
					message: "Multi-turn side conversations stay in BTW history.",
				};
			}
			if (existing.status !== "complete" || !existing.answer.trim()) {
				return { ok: false, error_code: "not_ready", message: "The /btw answer is not ready to branch." };
			}
			if (typeof ctx.isIdle === "function" && !ctx.isIdle()) {
				return { ok: false, error_code: "session_busy", message: "Wait for the current turn to finish before branching." };
			}
			const currentLeaf = ctx.sessionManager?.getLeafId?.() ?? null;
			if (existing.leafId && currentLeaf && existing.leafId !== currentLeaf) {
				return {
					ok: false,
					error_code: "leaf_changed",
					message: "The main session advanced since this /btw started, so it cannot be branched in place.",
				};
			}
			if (typeof ctx.sessionManager?.appendMessage !== "function") {
				return { ok: false, error_code: "unsupported", message: "This OMP build cannot branch from an extension." };
			}
			const now = Date.now();
			ctx.sessionManager.appendMessage({
				role: "user",
				content: [{ type: "text", text: existing.question }],
				timestamp: existing.createdAt || now,
			});
			ctx.sessionManager.appendMessage({
				role: "assistant",
				content: [{ type: "text", text: existing.answer }],
				api: ctx.model?.api ?? "messages",
				provider: ctx.model?.provider ?? "anthropic",
				model: ctx.model?.id ?? "unknown",
				usage: {
					input: 0,
					output: 0,
					cacheRead: 0,
					cacheWrite: 0,
					totalTokens: 0,
					cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
				},
				stopReason: "stop",
				timestamp: existing.updatedAt || now,
			});
			await ctx.sessionManager.flush?.();
			return { ok: true, branched: true, record_id: existing.id };
		}

		if (action === "set_model") {
			const spec = String(req?.model ?? "").trim();
			if (!spec) return { ok: false, error_code: "bad_model", message: "Model name is required." };
			const resolved =
				(typeof ctx.models?.resolve === "function" ? ctx.models.resolve(spec) : null) ??
				collectModels(ctx).find(m => m.qualified_id === spec || m.id === spec);
			if (!resolved || typeof pi?.setModel !== "function") {
				return { ok: false, error_code: "model_not_found", message: `Unknown OMP model: ${spec}` };
			}
			const target = typeof ctx.models?.resolve === "function" ? ctx.models.resolve(spec) : resolved;
			const applied = await pi.setModel(target);
			if (applied === false) {
				return { ok: false, error_code: "model_rejected", message: `OMP could not switch to ${spec}.` };
			}
			publishSessionSnapshot(pi, ctx);
			return { ok: true, model: spec };
		}

		if (action === "set_thinking") {
			const level = String(req?.level ?? "").trim().toLowerCase();
			if (!level || typeof pi?.setThinkingLevel !== "function") {
				return { ok: false, error_code: "unsupported", message: "Thinking level control is unavailable." };
			}
			pi.setThinkingLevel(level);
			publishSessionSnapshot(pi, ctx);
			return { ok: true, level };
		}

		if (action === "set_name") {
			const name = String(req?.name ?? "").trim();
			if (!name || typeof pi?.setSessionName !== "function") {
				return { ok: false, error_code: "unsupported", message: "Session rename is unavailable." };
			}
			pi.setSessionName(name);
			await ctx.sessionManager?.flush?.();
			publishSessionSnapshot(pi, ctx);
			return { ok: true, name };
		}

		return { ok: false, error_code: "unknown_action", message: `Unsupported OMP action: ${action}` };
	};

	const drain = async () => {
		if (!mailboxDir) return;
		if (draining) {
			drainQueued = true;
			return;
		}
		draining = true;
		try {
			do {
				drainQueued = false;
				let entries = [];
				try {
					entries = readdirSync(mailboxDir).sort();
				} catch {
					return;
				}
				for (const entry of entries) {
					if (!entry.startsWith("req-") || !entry.endsWith(".json")) continue;
					const reqPath = join(mailboxDir, entry);
					const reqId = entry.slice(4, -5);
					let payload = null;
					try {
						payload = JSON.parse(readFileSync(reqPath, "utf8"));
					} catch {
						continue;
					}
					drop(reqPath);
					let response;
					try {
						response = await handleRequest(payload);
					} catch (err) {
						response = {
							ok: false,
							error_code: "extension_error",
							message: oneLine(err?.message ?? err).slice(0, 400) || "OMP extension request failed.",
						};
					}
					try {
						atomicWriteJson(join(mailboxDir, `res-${reqId}.json`), response);
					} catch {}
				}
			} while (drainQueued && mailboxDir);
		} finally {
			draining = false;
		}
	};

	const bind = ctx => {
		if (typeof ctx?.runEphemeralTurn !== "function" || !existsSync(COMPANION)) {
			close();
			return;
		}
		const sessionId = String(ctx.sessionManager?.getSessionId?.() ?? "");
		if (!SAFE_ID_RE.test(sessionId)) {
			close();
			return;
		}
		if (watcher && activeSessionId === sessionId) {
			activeCtx = ctx;
			return;
		}
		close();
		activeCtx = ctx;
		activeSessionId = sessionId;
		mailboxDir = join(BTW_MAILBOX_ROOT, sessionId);
		readyFile = join(mailboxDir, "mailbox.ready");
		try {
			mkdirSync(mailboxDir, { recursive: true, mode: 0o700 });
			writeFileSync(`${readyFile}.tmp`, String(process.pid), { mode: 0o600 });
			renameSync(`${readyFile}.tmp`, readyFile);
			watcher = watch(mailboxDir, () => {
				void drain();
			});
			watcher.unref?.();
			watcher.on("error", () => {
				if (watcher) {
					try {
						watcher.close();
					} catch {}
					watcher = null;
				}
			});
			pollTimer = setInterval(() => {
				void drain();
			}, 120);
			pollTimer.unref?.();
			void drain();
		} catch {
			close();
		}
	};

	return { bind, close };
}

export default function pairlingAsk(pi) {
	let standsIn = false;
	const mailbox = createBtwMailboxController(pi);

	const standIn = () => {
		if (standsIn) return;
		const listed = pi.getAllTools().find(tool => tool.name === "ask");
		if (!listed) return;
		const source = listed.sourceInfo;
		if (source && source.source !== "builtin" && !String(source.path ?? "").startsWith("<builtin")) return;
		if (!listed.parameters) return report(false, "this OMP lists ask without its schema (getAllTools)");
		pi.registerTool({
			...likeTheBuiltIn(),
			name: "ask",
			description: listed.description,
			parameters: listed.parameters,
			execute: (callId, params, signal, _onUpdate, ctx) => ask(callId, params, signal, ctx),
		});
		standsIn = true;
		report(true, "");
	};

function createLivePartialStream() {
	let activeSessionId = "";
	let livePath = "";
	let bytesWritten = 0;

	const ensureLiveDir = () => {
		try {
			mkdirSync(LIVE_PARTIALS_DIR, { recursive: true, mode: 0o700 });
			return true;
		} catch {
			return false;
		}
	};

	const appendLines = lines => {
		if (!livePath || !lines.length) return;
		if (bytesWritten >= LIVE_PARTIALS_MAX_BYTES) return;
		const chunk = `${lines.join("\n")}\n`;
		const chunkBytes = Buffer.byteLength(chunk, "utf8");
		if (bytesWritten + chunkBytes > LIVE_PARTIALS_MAX_BYTES) return;
		if (!ensureLiveDir()) return;
		try {
			appendFileSync(livePath, chunk, { mode: 0o600 });
			bytesWritten += chunkBytes;
		} catch {
			// Live partial streaming is best-effort and must never interfere with OMP.
		}
	};

	const bind = ctx => {
		const sessionId = String(ctx?.sessionManager?.getSessionId?.() ?? "");
		if (!SAFE_ID_RE.test(sessionId)) return;
		if (activeSessionId && activeSessionId !== sessionId) {
			resetFile();
		}
		activeSessionId = sessionId;
		livePath = join(LIVE_PARTIALS_DIR, `${sessionId}.jsonl`);
	};

	const resetFile = () => {
		bytesWritten = 0;
		if (livePath) {
			drop(livePath);
		}
	};

	const streamKeyForMessage = message => {
		const ts = message?.timestamp;
		if (typeof ts === "number" && Number.isFinite(ts) && ts > 0) {
			return `omp-msg:${Math.trunc(ts)}`;
		}
		return "";
	};

	const onMessageStart = (ev, ctx) => {
		if (!activeSessionId) bind(ctx);
	};

	const onMessageUpdate = (ev, ctx) => {
		if (!activeSessionId) bind(ctx);
		if (!livePath) return;
		const msg = ev?.message;
		if (msg?.role !== "assistant") return;
		const ame = ev?.assistantMessageEvent;
		if (!ame || typeof ame !== "object") return;
		const streamKey = streamKeyForMessage(msg);
		if (!streamKey) return;
		const blockIndex =
			typeof ame.contentIndex === "number" && Number.isInteger(ame.contentIndex) && ame.contentIndex >= 0
				? ame.contentIndex
				: 0;
		if (ame.type === "text_end" || ame.type === "thinking_end") {
			return;
		}
		let isStreamableDelta = ame.type === "text_delta";
		if (!isStreamableDelta && ame.type === "thinking_delta") {
			const contentBlock = Array.isArray(msg.content) ? msg.content[blockIndex] : null;
			isStreamableDelta = Boolean(contentBlock && contentBlock.narration === true);
		}
		if (!isStreamableDelta || typeof ame.delta !== "string" || !ame.delta) return;
		appendLines([
			JSON.stringify({
				type: "partial_text",
				stream_key: streamKey,
				block_index: blockIndex,
				role: "assistant",
				delta: ame.delta,
				ts: new Date().toISOString(),
			}),
		]);
	};

	const onMessageEnd = (ev, ctx) => {
		if (!activeSessionId) bind(ctx);
		const msg = ev?.message;
		if (msg?.role !== "assistant") return;
		const stopReason = String(msg?.stopReason ?? "").trim().toLowerCase();
		if (stopReason === "aborted" || stopReason === "error") {
			const streamKey = streamKeyForMessage(msg);
			if (streamKey) {
				appendLines([
					JSON.stringify({
						type: "partial_end",
						stream_key: streamKey,
						block_index: null,
						reason: stopReason,
					}),
				]);
			}
		}
	};

	const onTurnEnd = () => {
		resetFile();
	};

	const close = () => {
		resetFile();
		activeSessionId = "";
		livePath = "";
	};

	return {
		bind,
		onMessageStart,
		onMessageUpdate,
		onMessageEnd,
		onTurnEnd,
		close,
	};
}

	const livePartials = createLivePartialStream();

	const onSessionActive = ctx => {
		try {
			standIn();
		} catch (error) {
			report(false, `this OMP refused the stand-in: ${oneLine(error?.message ?? error).slice(0, 200)}`);
		}
		publishSessionSnapshot(pi, ctx);
		mailbox.bind(ctx);
		livePartials.bind(ctx);
	};

	try {
		pi.on("session_start", (_event, ctx) => {
			onSessionActive(ctx);
		});
		pi.on("session_switch", (_event, ctx) => {
			onSessionActive(ctx);
		});
		pi.on("message_start", (event, ctx) => {
			try {
				livePartials.onMessageStart(event, ctx);
			} catch {}
		});
		pi.on("message_update", (event, ctx) => {
			try {
				livePartials.onMessageUpdate(event, ctx);
			} catch {}
		});
		pi.on("message_end", (event, ctx) => {
			try {
				livePartials.onMessageEnd(event, ctx);
			} catch {}
		});
		pi.on("turn_end", (_event, ctx) => {
			try {
				livePartials.onTurnEnd();
			} catch {}
			publishSessionSnapshot(pi, ctx);
		});
		pi.on("session_shutdown", () => {
			try {
				livePartials.close();
			} catch {}
			mailbox.close();
		});
	} catch (error) {
		report(false, `this OMP takes no session_start handler: ${oneLine(error?.message ?? error).slice(0, 200)}`);
	}
}
