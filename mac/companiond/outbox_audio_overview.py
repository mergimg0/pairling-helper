#!/usr/bin/env python3
"""Mac-side Audio Overview generator for Pairling Compose Notebooks.

1. Synthesizes a grounded two-host spoken script with source citations [1], [2]
   using the user's signed-in Mac provider CLI.
2. Renders full-quality Apple Silicon speech via the mlx-transcription-stack
   MLX-Audio engine (`mlx-community/Kokoro-82M-bf16`, voices `af_heart` &
   `am_michael`), encoding a compact `.m4a` AAC file via `/usr/bin/afconvert`.
3. Falls back gracefully to macOS `/usr/bin/say` + `afconvert` only when `uv`
   or MLX-Audio is unavailable on the host.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Callable

import outbox_ideation


MLX_KOKORO_MODEL_ID = "mlx-community/Kokoro-82M-bf16"
MLX_VOICE_HOST_A = "af_heart"
MLX_VOICE_HOST_B = "am_michael"
MLX_AUDIO_PACKAGE_SPEC = "mlx-audio==0.6.10"
MISAKI_PACKAGE_SPEC = "misaki[en]==0.9.4"
SPACY_EN_WHEEL_URL = (
    "https://github.com/explosion/spacy-models/releases/download/"
    "en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl"
)
SPACY_EN_PACKAGE_SPEC = f"en-core-web-sm @ {SPACY_EN_WHEEL_URL}"

AUDIO_OVERVIEW_SCRIPT_SYSTEM_PROMPT = (
    "You are writing a spoken Audio Overview for a Pairling Compose Notebook so a developer "
    "can listen to a clear, engaging walkthrough of their sources while away from their desk.\n"
    "Return ONLY a single valid JSON object with no markdown fences and no extra text:\n"
    "{\n"
    '  "title": "Audio Overview: <3 to 6 word topic>",\n'
    '  "turns": [\n'
    '    {"speaker": "A", "text": "Natural spoken sentences with no markdown, no code blocks, and no raw URLs.", "citations": [1, 2]},\n'
    '    {"speaker": "B", "text": "Sharp, conversational follow-up connecting what matters in the sources.", "citations": [2]}\n'
    "  ]\n"
    "}\n"
    "Rules:\n"
    "- Write 6 to 10 conversational turns alternating between speaker A and speaker B.\n"
    "- Keep `text` purely speakable plain English (spell out file names naturally, never put `[1]` inside `text` itself).\n"
    "- Put the exact integer source numbers from Attached Notebook Sources into each turn's `citations` array so the listener can tap and verify every claim in the written transcript.\n"
    "- Do not use filler banter or generic podcast intros. Start directly with the substance of the user's sources."
)

_INLINE_BRACKET_CITE_RE = re.compile(r"\s*\[\d+(?:\s*,\s*\d+)*\]")

_MLX_SYNTH_SCRIPT = r"""
import json
import sys
import numpy as np
from mlx_audio.tts.utils import load_model
from mlx_audio.audio_io import write as audio_write

payload = json.loads(sys.stdin.read())
model_id = payload["model_id"]
turns = payload["turns"]
wav_path = payload["wav_path"]

model = load_model(model_path=model_id)
sr = int(getattr(model, "sample_rate", 24000))
pause = np.zeros(int(sr * 0.24), dtype=np.float32)
chunks = []

for idx, turn in enumerate(turns):
    text = str(turn.get("text") or "").strip()
    voice = str(turn.get("voice") or "af_heart").strip()
    if not text:
        continue
    for res in model.generate(text=text, voice=voice, speed=1.0, lang_code="a", verbose=False):
        arr = np.asarray(res.audio, dtype=np.float32).reshape(-1)
        if arr.size > 0:
            chunks.append(arr)
    if idx + 1 < len(turns):
        chunks.append(pause)

if not chunks:
    raise RuntimeError("MLX TTS produced zero audio samples")

joined = np.concatenate(chunks, axis=0)
audio_write(wav_path, joined, sr, format="wav")
duration_sec = float(joined.size) / float(sr)
print(json.dumps({"ok": True, "duration_seconds": round(duration_sec, 2), "sample_rate": sr}))
"""


def strip_spoken_citations(text: str) -> str:
    """Ensure bracketed citation numbers or markdown formatting are never read aloud."""
    cleaned = _INLINE_BRACKET_CITE_RE.sub("", text or "")
    cleaned = cleaned.replace("**", "").replace("`", "")
    return " ".join(cleaned.split()).strip()


def normalize_overview_turns(raw_turns: Any) -> list[dict[str, Any]]:
    turns: list[dict[str, Any]] = []
    if not isinstance(raw_turns, list):
        return turns
    for idx, entry in enumerate(raw_turns[:16]):
        if not isinstance(entry, dict):
            continue
        speaker_raw = str(entry.get("speaker") or ("A" if idx % 2 == 0 else "B")).strip().upper()
        speaker = "B" if speaker_raw.startswith("B") or speaker_raw == "2" else "A"
        spoken = strip_spoken_citations(str(entry.get("text") or ""))
        if not spoken:
            continue
        raw_cites = entry.get("citations")
        citations: list[int] = []
        if isinstance(raw_cites, list):
            for c in raw_cites:
                if isinstance(c, int) and 1 <= c <= 128 and c not in citations:
                    citations.append(c)
                elif isinstance(c, str) and c.strip().isdigit():
                    val = int(c.strip())
                    if 1 <= val <= 128 and val not in citations:
                        citations.append(val)
        turns.append({
            "speaker": speaker,
            "voice": MLX_VOICE_HOST_B if speaker == "B" else MLX_VOICE_HOST_A,
            "text": spoken,
            "citations": citations,
        })
    return turns


def format_script_markdown(turns: list[dict[str, Any]]) -> str:
    """Render the readable transcript with inline [N] citation markers for the phone UI."""
    blocks: list[str] = []
    for turn in turns:
        speaker_label = "Host A" if turn.get("speaker") == "A" else "Host B"
        text = str(turn.get("text") or "").strip()
        if not text:
            continue
        cites = turn.get("citations") or []
        cite_suffix = ""
        if cites:
            cite_suffix = " " + " ".join(f"[{c}]" for c in cites)
        blocks.append(f"**{speaker_label}:** {text}{cite_suffix}")
    return "\n\n".join(blocks)


def _resolve_uv_binary(home_dir: Path | None = None) -> Path | None:
    home = (home_dir or Path.home()).expanduser()
    candidates = [
        home / ".local" / "bin" / "uv",
        Path("/opt/homebrew/bin/uv"),
        Path("/usr/local/bin/uv"),
    ]
    found_on_path = shutil.which("uv")
    if found_on_path:
        candidates.insert(0, Path(found_on_path))
    for candidate in candidates:
        try:
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return candidate
        except OSError:
            continue
    return None


def _is_kokoro_cached(home_dir: Path | None = None) -> bool:
    home = (home_dir or Path.home()).expanduser()
    hub_dir = home / ".cache" / "huggingface" / "hub" / "models--mlx-community--Kokoro-82M-bf16" / "snapshots"
    try:
        return hub_dir.is_dir() and any(hub_dir.iterdir())
    except OSError:
        return False


def _encode_wav_to_m4a(wav_path: Path, m4a_path: Path) -> None:
    afconvert = Path("/usr/bin/afconvert")
    if not afconvert.is_file():
        shutil.copyfile(wav_path, m4a_path)
        return
    proc = subprocess.run(
        [str(afconvert), "-f", "m4af", "-d", "aac", "-b", "96000", str(wav_path), str(m4a_path)],
        capture_output=True,
        text=True,
        timeout=90,
    )
    if proc.returncode != 0 or not m4a_path.is_file() or m4a_path.stat().st_size == 0:
        raise outbox_ideation.OutboxIdeationError(
            "audio_encode_failed",
            f"Could not encode Audio Overview to m4a: {(proc.stderr or proc.stdout or '').strip()[:240]}",
            status=502,
        )


def synthesize_audio_overview_file(
    *,
    turns: list[dict[str, Any]],
    output_m4a_path: Path,
    home_dir: Path | None = None,
    timeout_seconds: int = 240,
) -> dict[str, Any]:
    """Synthesize spoken turns to `output_m4a_path` using full-quality MLX Kokoro-82M-bf16."""
    if not turns:
        raise outbox_ideation.OutboxIdeationError(
            "empty_audio_script",
            "Audio Overview script contained no speakable turns.",
            status=502,
        )

    output_m4a_path.parent.mkdir(parents=True, exist_ok=True)
    local_py_raw = (os.environ.get("PAIRLING_MLX_AUDIO_PYTHON") or "").strip()
    local_py = Path(local_py_raw).expanduser() if local_py_raw else None
    has_local_py = (
        local_py is not None
        and not local_py.is_symlink()
        and local_py.is_file()
        and os.access(local_py, os.X_OK)
    )
    uv_bin = None if has_local_py else _resolve_uv_binary(home_dir=home_dir)

    with tempfile.TemporaryDirectory(prefix="pairling-audio-ov-") as tmp_dir:
        tmp_wav = Path(tmp_dir) / "overview.wav"
        if has_local_py or uv_bin is not None:
            env = dict(os.environ)
            home = (home_dir or Path.home()).expanduser()
            env["HOME"] = str(home)
            env["PATH"] = ":".join([str(home / ".local" / "bin"), "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"])
            if _is_kokoro_cached(home_dir=home):
                env["HF_HUB_OFFLINE"] = "1"
            cmd = (
                [str(local_py), "-c", _MLX_SYNTH_SCRIPT]
                if has_local_py
                else [
                    str(uv_bin), "run", "--no-project", "--python", "3.12",
                    "--with", MLX_AUDIO_PACKAGE_SPEC,
                    "--with", MISAKI_PACKAGE_SPEC,
                    "--with", SPACY_EN_PACKAGE_SPEC,
                    "python", "-c", _MLX_SYNTH_SCRIPT,
                ]
            )
            stdin_payload = json.dumps({"model_id": MLX_KOKORO_MODEL_ID, "turns": turns, "wav_path": str(tmp_wav)})
            try:
                proc = subprocess.run(cmd, input=stdin_payload, capture_output=True, text=True, timeout=timeout_seconds, env=env)
                if proc.returncode == 0 and tmp_wav.is_file() and tmp_wav.stat().st_size > 0:
                    _encode_wav_to_m4a(tmp_wav, output_m4a_path)
                    duration_seconds = None
                    for line in reversed((proc.stdout or "").splitlines()):
                        line = line.strip()
                        if line.startswith("{") and line.endswith("}"):
                            try:
                                meta = json.loads(line)
                                if isinstance(meta.get("duration_seconds"), (int, float)):
                                    duration_seconds = float(meta["duration_seconds"])
                                    break
                            except ValueError:
                                pass
                    return {"audio_path": output_m4a_path, "duration_seconds": duration_seconds, "tts_engine": "mlx-kokoro-82m-bf16"}
            except (OSError, subprocess.TimeoutExpired):
                pass

        # Graceful fallback for Macs without uv / MLX-Audio installed.
        say_bin = Path("/usr/bin/say")
        if say_bin.is_file():
            joined_speech = " ".join(str(t.get("text") or "") for t in turns).strip()
            aiff_path = Path(tmp_dir) / "fallback.aiff"
            proc = subprocess.run(
                [str(say_bin), "-o", str(aiff_path), "--", joined_speech],
                capture_output=True,
                text=True,
                timeout=120,
            )
            if proc.returncode == 0 and aiff_path.is_file() and aiff_path.stat().st_size > 0:
                _encode_wav_to_m4a(aiff_path, output_m4a_path)
                word_count = max(1, len(joined_speech.split()))
                approx_duration = round(word_count / 2.6, 1)
                return {
                    "audio_path": output_m4a_path,
                    "duration_seconds": approx_duration,
                    "tts_engine": "macos-say",
                }

    raise outbox_ideation.OutboxIdeationError(
        "tts_synthesis_failed",
        "Could not synthesize Audio Overview on this Mac.",
        status=502,
    )


def run_audio_overview(
    *,
    provider_id: str,
    model: str | None,
    materials: dict[str, Any] | None,
    history: list[dict[str, Any]] | None,
    draft_dir: Path,
    home_dir: Path | None = None,
    focus_instruction: str | None = None,
    timeout_seconds: int = 180,
    pairdrop_path_resolver: Callable[[str], Path | None] | None = None,
    binary_resolver: Callable[[str], Path | None] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    tts_synthesizer: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Generate a cited conversational script and render its `.m4a` Audio Overview."""
    materials_text = outbox_ideation.format_materials_context(
        materials,
        draft_dir=draft_dir,
        home_dir=home_dir,
        include_citation_numbers=True,
        pairdrop_path_resolver=pairdrop_path_resolver,
    )
    history_text = outbox_ideation.format_history_context(history)
    if not materials_text.strip() and not history_text.strip():
        raise outbox_ideation.OutboxIdeationError(
            "nothing_to_summarize",
            "Add active Sources or Think turns before creating an Audio Overview.",
            status=400,
        )

    parts: list[str] = []
    if materials_text.strip():
        parts.append("## Attached Notebook Sources\n" + materials_text)
    if history_text.strip():
        parts.append(history_text)
    req = "### Audio Overview Request\nWrite the two-host spoken Audio Overview JSON grounded in these numbered sources."
    extra = (focus_instruction or "").strip()
    if extra:
        req += f"\n\nUser focus:\n{extra}"
    parts.append(req)

    cwd = outbox_ideation.resolve_ideation_cwd(materials=materials, draft_dir=draft_dir, home_dir=home_dir)
    raw_script = outbox_ideation._execute_provider_prompt(
        provider_id=provider_id,
        model=model,
        system_prompt=AUDIO_OVERVIEW_SCRIPT_SYSTEM_PROMPT,
        user_prompt="\n\n".join(parts),
        cwd=cwd,
        draft_dir=draft_dir,
        home_dir=home_dir,
        timeout_seconds=timeout_seconds,
        allow_tools=False,
        binary_resolver=binary_resolver,
        runner=runner,
    )

    parsed = outbox_ideation._extract_json_object(raw_script)
    if parsed is not None:
        title = str(parsed.get("title") or "").strip()[:120] or "Audio Overview"
        turns = normalize_overview_turns(parsed.get("turns"))
    else:
        title = "Audio Overview"
        turns = []

    if not turns:
        fallback_spoken = strip_spoken_citations(raw_script)[:4_000]
        if not fallback_spoken:
            raise outbox_ideation.OutboxIdeationError(
                "empty_audio_script",
                "Provider returned an empty Audio Overview script.",
                status=502,
            )
        turns = [{
            "speaker": "A",
            "voice": MLX_VOICE_HOST_A,
            "text": fallback_spoken,
            "citations": [1],
        }]

    script_markdown = format_script_markdown(turns)
    audio_dir = draft_dir / "audio_overviews"
    audio_dir.mkdir(parents=True, exist_ok=True)
    file_name = f"audio_overview_{secrets.token_hex(6)}.m4a"
    output_m4a = audio_dir / file_name

    synth_fn = tts_synthesizer or synthesize_audio_overview_file
    synth_result = synth_fn(
        turns=turns,
        output_m4a_path=output_m4a,
        home_dir=home_dir,
    )
    return {
        "title": title,
        "script_markdown": script_markdown,
        "turns": turns,
        "audio_path": Path(synth_result["audio_path"]),
        "audio_file_name": Path(synth_result["audio_path"]).name,
        "duration_seconds": synth_result.get("duration_seconds"),
        "tts_engine": str(synth_result.get("tts_engine") or "mlx-kokoro-82m-bf16"),
    }
