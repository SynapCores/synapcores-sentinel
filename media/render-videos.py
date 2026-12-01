#!/usr/bin/env python3
"""Render branded local video lessons from reviewed scene JSON.

Rendering and storyboards are local. Only explicit --tts sends narration text
to OpenAI; screenshots, evidence, configuration and credentials are not inputs.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import textwrap
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
MODEL = "gpt-4o-mini-tts-2025-12-15"
VOICE = "coral"
API_URL = "https://api.openai.com/v1/audio/speech"
W, H = 1920, 1080
BG = "#09111f"
PANEL = "#142238"
TEXT = "#edf4fc"
MUTED = "#a4b5ca"
TEAL = "#72dfc5"
BLUE = "#80b8fa"
PURPLE = "#a697ef"
MAX_BODY = 64 * 1024 * 1024
DEFAULT_INSTRUCTIONS = (
    "Speak in a warm, clear professional female presentation voice, measured and "
    "confident. Technical terms should be precise. Pronounce SynapCores as sin-ap "
    "cores, nftables as N F tables, and mTLS as mutual T L S. Pause naturally at "
    "paragraphs. Read commands clearly. Do not add, remove, or paraphrase words."
)
INSTRUCTIONS = DEFAULT_INSTRUCTIONS


def utc_now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def digest(path):
    result = hashlib.sha256()
    with Path(path).open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n")


def run(command, *, timeout=300, cwd=None, log=None):
    # No shell and no credential-bearing arguments. Bound every child process.
    command = [str(v) for v in command]
    if Path(command[0]).name == "ffmpeg":
        command[1:1] = ["-filter_threads", "2", "-filter_complex_threads", "2"]
    result = subprocess.run(command, cwd=cwd,
                            capture_output=True, timeout=timeout)
    if log:
        Path(log).write_bytes(result.stdout + result.stderr)
    if result.returncode:
        raise RuntimeError(f"{Path(str(command[0])).name} failed; inspect the local render log")
    return result.stdout


def probe(path):
    value = json.loads(run(["ffprobe", "-v", "error", "-show_format", "-show_streams",
                            "-of", "json", path], timeout=30))
    duration = float(value["format"]["duration"])
    if not math.isfinite(duration) or duration <= 0 or duration > 14400:
        raise ValueError("Media has an invalid or excessive duration")
    value["duration_seconds"] = duration
    return value


def resolve_local(value, *, base=ROOT):
    if not isinstance(value, str) or not value or re.match(r"^[a-z]+://", value, re.I):
        raise ValueError("Capture/evidence paths must be local filesystem paths")
    path = Path(value)
    return (base / path).resolve() if not path.is_absolute() else path.resolve()


def load_script(path):
    document = json.loads(path.read_text())
    scenes = document.get("scenes")
    if not isinstance(scenes, list) or not 1 <= len(scenes) <= 180:
        raise ValueError("A video requires 1..180 scenes")
    ids = set()
    for scene in scenes:
        identifier = scene.get("id", "")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,90}", identifier) or identifier in ids:
            raise ValueError("Scene ids must be unique filename-safe identifiers")
        ids.add(identifier)
        for field, maximum in [("title", 220), ("narration", 30000)]:
            if not isinstance(scene.get(field), str) or not 1 <= len(scene[field]) <= maximum:
                raise ValueError(f"Scene {identifier}: invalid {field}")
        if not isinstance(scene.get("bullets", []), list) or len(scene.get("bullets", [])) > 5:
            raise ValueError(f"Scene {identifier}: at most five bullets")
        rows = scene.get("option_rows", [])
        if not isinstance(rows, list) or len(rows) > 5:
            raise ValueError(f"Scene {identifier}: at most five option rows")
        for row in rows:
            if not isinstance(row, dict) or not all(key in row for key in ("key", "default", "meaning")):
                raise ValueError(f"Scene {identifier}: malformed option row")
        stages = scene.get("workflow_steps")
        if stages is not None and (not isinstance(stages, list) or not 1 <= len(stages) <= 5
                                   or any(not isinstance(stage, str) or not 1 <= len(stage) <= 160
                                          for stage in stages)):
            raise ValueError(f"Scene {identifier}: workflow_steps requires 1..5 short labels")
        note = scene.get("source_note")
        if note is not None and (not isinstance(note, str) or len(note) > 500):
            raise ValueError(f"Scene {identifier}: source_note exceeds its short footer bound")
        if "end_card" in scene and not isinstance(scene["end_card"], bool):
            raise ValueError(f"Scene {identifier}: end_card must be a boolean")
    return document


def load_tts_instructions(path=None):
    if path is None:
        return DEFAULT_INSTRUCTIONS
    with Path(path).open("rb") as source:
        raw = source.read(4097)
    if len(raw) > 4096:
        raise ValueError("Reviewed TTS instructions must be at most 4096 UTF-8 bytes")
    text = raw.decode("utf-8")
    if not text.strip() or "\0" in text:
        raise ValueError("Reviewed TTS instructions must be nonempty UTF-8 text without NUL")
    return text


def narration_chunks(text, limit=4096):
    """Split on paragraphs/sentences where possible, preserving all words."""
    result, pending = [], ""
    for word in text.split():
        if len(word) > limit:
            raise ValueError("Narration contains a word longer than the API input limit")
        candidate = f"{pending} {word}".strip()
        if len(candidate) > limit:
            result.append(pending)
            pending = word
        else:
            pending = candidate
    if pending:
        result.append(pending)
    return result


def read_key(path):
    if path:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != os.getuid():
                raise ValueError("API key file must be an owner-controlled regular mode-0600 file")
            raw = os.read(fd, 4097)
            if len(raw) > 4096:
                raise ValueError("API key file exceeds the private credential bound")
            key = raw.decode().strip()
        finally:
            os.close(fd)
    else:
        key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not key or len(key) > 4096 or any(ch.isspace() for ch in key):
        raise ValueError("Explicit --tts needs OPENAI_API_KEY or a private --api-key-file; key value is never logged")
    return key


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def synthesize(text, output, key, voice):
    """Only the reviewed generic narration enters input; no captures/evidence."""
    output.parent.mkdir(parents=True, exist_ok=True)
    fingerprint = hashlib.sha256((MODEL + voice + INSTRUCTIONS + text).encode()).hexdigest()
    sidecar = output.with_suffix(".tts.json")
    if output.is_file() and sidecar.is_file():
        prior = json.loads(sidecar.read_text())
        if prior.get("input_fingerprint") == fingerprint and prior.get("audio_sha256") == digest(output):
            return "cached_openai_tts"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    pieces = []
    for index, chunk in enumerate(narration_chunks(text)):
        raw = output.with_name(f".{output.stem}-part-{index}.raw.wav")
        normalized = output.with_name(f"_tts-{output.stem}-part-{index}.wav")
        payload = json.dumps({"model": MODEL, "voice": voice, "input": chunk,
                              "instructions": INSTRUCTIONS, "response_format": "wav"}).encode()
        request = urllib.request.Request(API_URL, data=payload, method="POST",
                                        headers={"Authorization": "Bearer " + key,
                                                 "Content-Type": "application/json"})
        try:
            with opener.open(request, timeout=180) as response:
                with raw.open("wb") as target:
                    total = 0
                    deadline = time.monotonic() + 180
                    while block := response.read(65536):
                        if time.monotonic() > deadline:
                            raise TimeoutError("bounded audio download deadline")
                        total += len(block)
                        if total > MAX_BODY:
                            raise RuntimeError("OpenAI TTS audio exceeded its bounded response size")
                        target.write(block)
            os.chmod(raw, 0o600)
        except urllib.error.HTTPError as error:
            # Do not read/print response bodies or stringify credential-bearing requests.
            raise RuntimeError(f"OpenAI TTS HTTP {error.code}; response body omitted") from None
        except (urllib.error.URLError, TimeoutError):
            raise RuntimeError("OpenAI TTS transport failed; no automatic retry to avoid duplicate paid generation") from None
        run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-threads", "2",
             "-i", raw, "-vn", "-ac", "1", "-ar", "48000", "-c:a", "pcm_s16le", normalized],
            timeout=120)
        raw.unlink(missing_ok=True)
        pieces.append(normalized)
    concat = output.with_suffix(".parts.txt")
    # Paths below are generated filename-safe relative names, not shell strings.
    concat.write_text("".join(f"file '{p.name}'\n" for p in pieces))
    temporary = output.with_name("." + output.name)
    run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-threads", "2",
         "-f", "concat", "-safe", "1", "-i", concat.name, "-c:a", "pcm_s16le", temporary.name],
        cwd=output.parent, timeout=120)
    temporary.replace(output)
    for item in [concat, *pieces]:
        item.unlink(missing_ok=True)
    write_json(sidecar, {"model": MODEL, "voice": voice, "generated_at_utc": utc_now(),
                         "input_fingerprint": fingerprint, "audio_sha256": digest(output),
                         "provider": "OpenAI", "input_scope": "reviewed scene narration only"})
    return "openai_tts"


class Renderer:
    def __init__(self, capture_map, *, logo, review, voice_kind):
        try:
            from PIL import Image, ImageDraw, ImageFont, ImageOps
        except ImportError:
            raise RuntimeError("Pillow is required; use the private environment described in media/README.md") from None
        self.Image, self.Draw, self.Font, self.Ops = Image, ImageDraw, ImageFont, ImageOps
        self.capture_map = capture_map
        self.logo = Image.open(logo).convert("RGBA")
        self.review, self.voice_kind = review, voice_kind
        self.font_root = Path("/System/Library/Fonts/Supplemental")
        self.warnings = []

    def font(self, size, *, bold=False, mono=False):
        candidates = ([Path("/System/Library/Fonts/Menlo.ttc")] if mono else []) + [
            self.font_root / ("Arial Bold.ttf" if bold else "Arial.ttf"),
            Path("/usr/share/fonts/truetype/dejavu") / ("DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf"),
        ]
        for path in candidates:
            if path.exists():
                return self.Font.truetype(str(path), size)
        raise RuntimeError("A readable TrueType font is required; install Arial or DejaVu Sans")

    def wrap(self, draw, text, font, width):
        lines = []
        for paragraph in str(text).splitlines() or [""]:
            pending = ""
            for word in paragraph.split():
                candidate = f"{pending} {word}".strip()
                if draw.textlength(candidate, font=font) <= width:
                    pending = candidate
                    continue
                if pending:
                    lines.append(pending)
                    pending = ""
                while draw.textlength(word, font=font) > width:
                    split = max(1, int(len(word) * width / max(draw.textlength(word, font=font), 1)))
                    while split > 1 and draw.textlength(word[:split], font=font) > width:
                        split -= 1
                    # Long option names/paths wrap at their existing separators
                    # so a technical identifier is not split halfway through a word.
                    boundaries = [i + 1 for i, char in enumerate(word[:split])
                                  if char in "_.:/-" and i + 1 >= split * .45]
                    if boundaries:
                        split = boundaries[-1]
                    lines.append(word[:split])
                    word = word[split:]
                pending = word
            lines.append(pending)
        return lines

    def text_box(self, draw, text, box, *, size=34, minimum=24, fill=TEXT, bold=False, mono=False, spacing=1.24, identifier=""):
        x, y, width, height = box
        for chosen in range(size, minimum - 1, -1):
            font = self.font(chosen, bold=bold, mono=mono)
            lines = self.wrap(draw, text, font, width)
            line_height = int(chosen * spacing)
            if len(lines) * line_height <= height:
                break
        maximum = max(1, int(height // line_height))
        if len(lines) > maximum:
            self.warnings.append(f"{identifier}: text exceeds its frame box; supporting script retains full text")
            lines = lines[:maximum]
            lines[-1] = lines[-1].rstrip(".") + "…"
        for line in lines:
            draw.text((x, y), line, font=font, fill=fill)
            y += line_height
        return y

    def capture_for(self, scene):
        mapping = self.capture_map
        captures = mapping.get("captures", {})
        value = (scene.get("capture") or mapping.get("scene_captures", {}).get(scene["id"])
                 or mapping.get("scenes", {}).get(scene["id"]) or mapping.get(scene["id"]))
        if isinstance(value, str) and value in captures:
            value = captures[value]
        if value is None:
            return None
        if isinstance(value, str):
            value = {"path": value}
        if not isinstance(value, dict) or "path" not in value:
            raise ValueError(f"Scene {scene['id']}: capture mapping requires a local path")
        path = resolve_local(value["path"])
        if not path.is_file():
            raise ValueError(f"Scene {scene['id']}: mapped capture is missing")
        return {**value, "resolved_path": path}

    def base(self, scene, index, count, video_title):
        image = self.Image.new("RGB", (W, H), BG)
        draw = self.Draw.Draw(image)
        draw.rectangle((0, 0, W, 8), fill=TEAL)
        draw.ellipse((1430, 500, 2350, 1450), fill="#0d1a31")
        draw.text((88, 54), "SYNAPCORES", font=self.font(27, bold=True), fill=TEAL)
        draw.text((300, 54), "SENTINEL", font=self.font(27), fill=TEXT)
        eyebrow = str(scene.get("eyebrow", "TECHNICAL WALKTHROUGH"))
        self.text_box(draw, eyebrow.upper(), (88, 110, 1500, 42), size=23, minimum=20, fill=BLUE,
                      bold=True, identifier=scene["id"] + " eyebrow")
        self.text_box(draw, scene["title"], (88, 158, 1510, 150), size=66, minimum=46,
                      bold=True, spacing=1.12, identifier=scene["id"] + " title")
        draw.rounded_rectangle((1675, 38, 1832, 247), radius=16, fill="#f7fafb")
        logo = self.Ops.contain(self.logo, (143, 195))
        image.paste(logo, (1682 + (143 - logo.width) // 2, 45 + (195 - logo.height) // 2), logo)
        draw.line((88, 1008, 1832, 1008), fill="#29425d", width=2)
        title = video_title.split("—")[0].strip()
        draw.text((88, 1032), title[:58], font=self.font(21), fill=MUTED)
        footer = "AI-generated narration" if self.voice_kind == "ai" else "Supplied narration"
        if self.review:
            footer = "STORYBOARD REVIEW · narration pending"
        draw.text((1060, 1033), footer, font=self.font(20), fill=TEAL if not self.review else "#efc47a")
        draw.text((1725, 1030), f"{index + 1:02d} / {count:02d}", font=self.font(23, bold=True), fill=TEXT)
        return image, draw

    def option_table(self, draw, scene):
        rows = scene["option_rows"]
        top, bottom = 325, 938
        draw.rounded_rectangle((88, top, 1832, bottom), radius=18, fill=PANEL, outline="#2b425d", width=2)
        columns = [(112, 575, "OPTION"), (714, 315, "DEFAULT / EXAMPLE"), (1055, 744, "WHAT IT DOES")]
        for x, width, name in columns:
            draw.text((x, top + 19), name, font=self.font(21, bold=True), fill=TEAL)
        row_h = (bottom - top - 66) / max(len(rows), 1)
        for index, row in enumerate(rows):
            y = top + 66 + index * row_h
            draw.line((110, y, 1808, y), fill="#2a3d54", width=1)
            values = [str(row["key"]), format_value(row["default"]), str(row["meaning"])]
            for column, ((x, width, _), value) in enumerate(zip(columns, values)):
                self.text_box(draw, value, (x, y + 15, width, row_h - 25), size=29 if column == 2 else 27,
                              minimum=23, fill=TEXT if column != 1 else BLUE, bold=column == 0,
                              mono=column < 2, identifier=f"{scene['id']} {row['key']}")

    def bullet_panel(self, draw, scene, box):
        x, y, width, height = box
        draw.rounded_rectangle((x, y, x + width, y + height), radius=18, fill=PANEL,
                               outline="#2b425d", width=2)
        items = scene.get("bullets", [])
        row_h = (height - 44) / max(len(items), 1)
        for i, bullet in enumerate(items):
            pos = y + 24 + i * row_h
            draw.ellipse((x + 26, pos + 12, x + 36, pos + 22), fill=TEAL)
            self.text_box(draw, bullet, (x + 56, pos, width - 84, row_h - 12), size=34,
                          minimum=27, identifier=scene["id"] + " bullet")

    def capture_panel(self, image, draw, scene, capture, box):
        x, y, width, height = map(int, box)
        draw.rounded_rectangle((x, y, x + width, y + height), radius=18, fill="#101a2c",
                               outline="#35516e", width=2)
        label = capture.get("label", "RECORDED PRODUCT CAPTURE")
        draw.text((x + 24, y + 17), str(label)[:85], font=self.font(22, bold=True), fill=TEAL)
        path = capture["resolved_path"]
        if path.suffix.lower() in (".txt", ".log"):
            text = path.read_text(errors="replace")[:30000]
            if capture.get("excerpt"):
                text = str(capture["excerpt"])
            elif "start_line" in capture or "max_lines" in capture:
                start = max(0, int(capture.get("start_line", 1)) - 1)
                text = "\n".join(text.splitlines()[start:start + min(32, int(capture.get("max_lines", 22)))])
            text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text).expandtabs(4)
            text = "".join(char for char in text if char in "\n\r" or char.isprintable())
            self.text_box(draw, text, (x + 24, y + 67, width - 48, height - 100), size=27,
                          minimum=22, mono=True, fill="#d7e7f8", spacing=1.10,
                          identifier=scene["id"] + " captured console")
        else:
            captured = self.Image.open(path).convert("RGB")
            captured = self.Ops.contain(captured, (width - 30, height - 83))
            image.paste(captured, (x + (width - captured.width) // 2,
                                   y + 62 + (height - 83 - captured.height) // 2))

    def supporting_card(self, draw, scene, box):
        x, y, width, height = box
        draw.rounded_rectangle((x, y, x + width, y + height), radius=18, fill="#111c30",
                               outline="#35516e", width=2)
        code = scene.get("code")
        if code:
            if isinstance(code, list):
                code = "\n".join(str(v) for v in code)
            draw.text((x + 26, y + 20), "OPERATOR REFERENCE", font=self.font(23, bold=True), fill=TEAL)
            self.text_box(draw, code, (x + 26, y + 77, width - 52, height - 102), size=31,
                          minimum=23, mono=True, fill="#dce9fa", spacing=1.35,
                          identifier=scene["id"] + " code")
            return
        evidence = scene.get("evidence_file")
        facts = []
        if evidence:
            # These are approved public/sanitized evidence documents, never sent to TTS.
            if isinstance(evidence, list):
                evidence = evidence[0] if evidence else None
            if evidence:
                path = resolve_local(evidence)
                if path.is_file() and path.suffix == ".json":
                    value = json.loads(path.read_text())
                    for key in ("version", "passed", "attempts", "retained_events", "drop_rule_packets_observed", "ipv4", "ipv6"):
                        if key in value and isinstance(value[key], (str, int, float, bool)):
                            facts.append((key.replace("_", " "), format_value(value[key])))
                    if isinstance(value.get("cargo_tests"), dict):
                        facts.append(("Rust tests", str(value["cargo_tests"].get("tests", "recorded"))))
        label = "RECORDED VALIDATION" if facts else "WORKFLOW"
        draw.text((x + 28, y + 24), label, font=self.font(23, bold=True), fill=TEAL)
        if facts:
            row_h = min(83, (height - 140) / max(len(facts), 1))
            for index, (key, value) in enumerate(facts[:7]):
                yy = y + 82 + index * row_h
                draw.text((x + 30, yy), key.title(), font=self.font(27), fill=MUTED)
                self.text_box(draw, value, (x + width * .57, yy, width * .38, row_h - 8), size=32,
                              minimum=24, bold=True, fill=TEXT, identifier=scene["id"] + " proof")
        else:
            stages = scene.get("workflow_steps") or ["OBSERVE", "VERIFY", "DECIDE", "RECORD"]
            row_pitch = min(105, (height - 150) / len(stages))
            for index, name in enumerate(stages):
                yy = y + 100 + index * row_pitch
                draw.rounded_rectangle((x + 55, yy, x + width - 55, yy + 71), radius=14,
                                       fill="#1d3150", outline="#446282", width=1)
                if scene.get("workflow_steps"):
                    self.text_box(draw, f"{index + 1:02d}  {name}",
                                  (x + 83, yy + 13, width - 138, 55), size=27, minimum=22,
                                  bold=True, identifier=scene["id"] + " workflow step")
                else:
                    draw.text((x + 83, yy + 17), f"{index + 1:02d}  {name}",
                              font=self.font(27, bold=True), fill=TEXT)
        if evidence:
            self.text_box(draw, "Source: " + str(evidence), (x + 28, y + height - 70, width - 56, 58),
                          size=19, minimum=17, fill=MUTED, identifier=scene["id"] + " evidence path")

    def full_capture_frame(self, scene, capture, index, count):
        """Give genuine desktop captures most of the frame, retaining all UI."""
        image = self.Image.new("RGB", (W, H), BG)
        draw = self.Draw.Draw(image)
        draw.rectangle((0, 0, W, 8), fill=TEAL)
        draw.text((48, 30), "SYNAPCORES SENTINEL", font=self.font(27, bold=True), fill=TEAL)
        self.text_box(draw, capture.get("label", "RECORDED PRODUCT CAPTURE"),
                      (490, 32, 1240, 37), size=21, minimum=19, fill=BLUE,
                      bold=True, identifier=scene["id"] + " capture label")
        self.text_box(draw, scene["title"], (48, 85, 1680, 64), size=42, minimum=34,
                      bold=True, spacing=1.1, identifier=scene["id"] + " capture title")
        draw.rounded_rectangle((1778, 17, 1872, 142), radius=12, fill="#f7fafb")
        logo = self.Ops.contain(self.logo, (84, 115))
        image.paste(logo, (1783 + (84 - logo.width) // 2,
                           22 + (115 - logo.height) // 2), logo)
        draw.rounded_rectangle((48, 166, 1872, 994), radius=14, fill="#101a2c",
                               outline="#35516e", width=2)
        captured = self.Image.open(capture["resolved_path"]).convert("RGB")
        captured = self.Ops.contain(captured, (1810, 814))
        image.paste(captured, (48 + (1824 - captured.width) // 2,
                               166 + (828 - captured.height) // 2))
        draw.line((48, 1013, 1872, 1013), fill="#29425d", width=2)
        draw.text((48, 1032), "SynapCores Sentinel", font=self.font(21), fill=MUTED)
        footer = "AI-generated narration" if self.voice_kind == "ai" else "Supplied narration"
        if self.review:
            footer = "STORYBOARD REVIEW · narration pending"
        draw.text((1060, 1033), footer, font=self.font(20),
                  fill="#efc47a" if self.review else TEAL)
        draw.text((1725, 1030), f"{index + 1:02d} / {count:02d}",
                  font=self.font(23, bold=True), fill=TEXT)
        return image

    def closing_card(self, draw, scene=None):
        draw.rounded_rectangle((88, 328, 1832, 938), radius=22,
                               fill=PANEL, outline="#446483", width=2)
        draw.text((142, 390), "GET YOUR FREE COPY", font=self.font(78, bold=True), fill=TEXT)
        draw.text((142, 510), "synapcores.com", font=self.font(91, bold=True), fill=TEAL)
        draw.text((146, 655), "LINUX ARM64   ·   MACOS ARM64   ·   SOURCE",
                  font=self.font(31, bold=True), fill=BLUE)
        revised = scene and (scene.get("end_card") or scene["id"] in ("product-14", "deploy-24"))
        invitation = ("Start with one server. Connect its logs. Test the protection."
                      if revised else "Start in dry-run. Review the environment. Respond within policy.")
        draw.text((146, 735), invitation,
                  font=self.font(30), fill=TEXT)
        self.text_box(draw, "Learn more about SynapCores Sentinel at the SynapCores homepage.",
                      (146, 823, 1580, 82), size=23, minimum=22, fill=MUTED,
                      identifier="closing release destination")

    def render(self, scene, index, count, title, output):
        capture = self.capture_for(scene)
        is_full_image = (capture and capture.get("full_width", False)
                         and capture["resolved_path"].suffix.lower() not in (".txt", ".log")
                         and not scene.get("option_rows"))
        if is_full_image:
            image = self.full_capture_frame(scene, capture, index, count)
        else:
            image, draw = self.base(scene, index, count, title)
        if is_full_image:
            pass
        elif scene["id"] in ("12-close", "feature-22", "product-14", "deploy-24") or scene.get("end_card"):
            self.closing_card(draw, scene)
        elif scene.get("option_rows"):
            self.option_table(draw, scene)
        elif capture:
            if capture.get("full_width", False):
                self.capture_panel(image, draw, scene, capture, (88, 328, 1744, 610))
            else:
                self.capture_panel(image, draw, scene, capture, (88, 328, 1136, 610))
                self.bullet_panel(draw, scene, (1250, 328, 582, 610))
        else:
            self.bullet_panel(draw, scene, (88, 328, 870, 610))
            self.supporting_card(draw, scene, (986, 328, 846, 610))
        if scene.get("source_note"):
            if is_full_image:
                draw = self.Draw.Draw(image)
                box = (48, 995, 1824, 17)
            else:
                box = (88, 963, 1744, 35)
            self.text_box(draw, scene["source_note"], box, size=14, minimum=14,
                          fill=MUTED, spacing=1.1, identifier=scene["id"] + " source note")
        output.parent.mkdir(parents=True, exist_ok=True)
        image.save(output, optimize=True)
        return {"frame": str(output), "capture": str(capture["resolved_path"]) if capture else None,
                "capture_label": capture.get("label") if capture else None,
                "frame_sha256": digest(output)}

    def contact_sheet(self, frames, output, label):
        columns, tile_w, tile_h = 4, 480, 300
        rows = math.ceil(len(frames) / columns)
        image = self.Image.new("RGB", (columns * tile_w, rows * tile_h + 70), BG)
        draw = self.Draw.Draw(image)
        draw.text((18, 18), label + " · STORYBOARD REVIEW", font=self.font(28, bold=True), fill=TEXT)
        for index, frame in enumerate(frames):
            thumbnail = self.Image.open(frame).resize((480, 270), self.Image.Resampling.LANCZOS)
            x, y = index % columns * tile_w, 70 + index // columns * tile_h
            image.paste(thumbnail, (x, y))
            draw.text((x + 10, y + 274), f"Scene {index + 1:02d}", font=self.font(18), fill=MUTED)
        image.save(output, quality=92)


def format_value(value):
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def srt_time(seconds):
    ms = max(0, round(seconds * 1000))
    hours, remainder = divmod(ms, 3600000)
    minutes, remainder = divmod(remainder, 60000)
    whole, millis = divmod(remainder, 1000)
    return f"{hours:02d}:{minutes:02d}:{whole:02d},{millis:03d}"


def caption_chunks(text):
    chunks, words = [], []
    for word in text.split():
        candidate = " ".join([*words, word])
        if len(candidate) > 84 and words:
            chunks.append(" ".join(words))
            words = [word]
        else:
            words.append(word)
    if words:
        chunks.append(" ".join(words))
    return chunks


def metadata_escape(value):
    return str(value).replace("\\", "\\\\").replace("=", "\\=").replace(";", "\\;").replace("#", "\\#").replace("\n", " ")


def mp4_atoms(data, start=0, end=None):
    end = len(data) if end is None else end
    while start + 8 <= end:
        size = struct.unpack_from(">I", data, start)[0]
        kind, header = data[start + 4:start + 8], 8
        if size == 1:
            size, header = struct.unpack_from(">Q", data, start + 8)[0], 16
        elif size == 0:
            size = end - start
        if size < header or start + size > end:
            raise ValueError("Invalid MP4 atom bounds")
        yield (kind, start, start + header, start + size)
        start += size


def validate_chapters(path, scenes, log_dir):
    """Check both independent chapter encodings, retaining probe diagnostics.

    FFprobe attempts a decoder even for its known BIN_DATA QuickTime chapter
    metadata track. Its codec98314 notice is recorded, never hidden; this track
    is validated by actual independent chapter parsing instead of A/V decoding.
    """
    path, log_dir = Path(path), Path(log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    data = path.read_bytes()
    moov = next(atom for atom in mp4_atoms(data) if atom[0] == b"moov")
    children = list(mp4_atoms(data, moov[2], moov[3]))
    references, qt_tracks, chpl_atoms = [], [], []
    movie_timescale = None
    for atom in children:
        kind, start, body, end = atom
        if kind == b"mvhd":
            movie_timescale = struct.unpack_from(">I", data, body + (20 if data[body] == 1 else 12))[0]
        if kind == b"udta":
            chpl_atoms.extend(item for item in mp4_atoms(data, body, end) if item[0] == b"chpl")
        if kind != b"trak":
            continue
        track_children = list(mp4_atoms(data, body, end))
        tkhd = next(item for item in track_children if item[0] == b"tkhd")
        track_id = struct.unpack_from(">I", data, tkhd[2] + (20 if data[tkhd[2]] == 1 else 12))[0]
        for tref in (item for item in track_children if item[0] == b"tref"):
            references.extend(item for item in mp4_atoms(data, tref[2], tref[3]) if item[0] == b"chap")
        mdia = next(item for item in track_children if item[0] == b"mdia")
        mdia_children = list(mp4_atoms(data, mdia[2], mdia[3]))
        minf = next(item for item in mdia_children if item[0] == b"minf")
        stbl = next(item for item in mp4_atoms(data, minf[2], minf[3]) if item[0] == b"stbl")
        samples = list(mp4_atoms(data, stbl[2], stbl[3]))
        stsd = next(item for item in samples if item[0] == b"stsd")
        entries = list(mp4_atoms(data, stsd[2] + 8, stsd[3]))
        if not any(item[0] == b"text" for item in entries):
            continue
        stsz = next(item for item in samples if item[0] == b"stsz")
        sample_count = struct.unpack_from(">I", data, stsz[2] + 8)[0]
        qt_tracks.append((atom, track_id, sample_count))
    if movie_timescale != 1000 or len(chpl_atoms) != 1 or len(qt_tracks) != 1:
        raise ValueError("MP4 requires explicit timescale1000 and both Nero/QuickTime chapter structures")
    if qt_tracks[0][2] != len(scenes):
        raise ValueError("QuickTime chapter sample count does not match scenes")
    referenced_ids = [struct.unpack_from(">I", data, offset)[0]
                      for item in references for offset in range(item[2], item[3], 4)]
    if qt_tracks[0][1] not in referenced_ids:
        raise ValueError("QuickTime chapter track is not referenced")
    titles = [scene["title"] for scene in scenes]
    diagnostics = {}
    with tempfile.TemporaryDirectory(prefix="sentinel-chapter-proof-", dir="/private/tmp") as temporary:
        for variant in ("quicktime_only", "nero_only"):
            altered = bytearray(data)
            removed = chpl_atoms if variant == "quicktime_only" else [qt_tracks[0][0], *references]
            for item in removed:
                altered[item[1] + 4:item[1] + 8] = b"free"
            fixture = Path(temporary) / (variant + ".mp4")
            fixture.write_bytes(altered)
            result = subprocess.run(["ffprobe", "-v", "warning", "-show_chapters", "-of", "json", str(fixture)],
                                    capture_output=True, timeout=30)
            warning = result.stderr.decode(errors="replace")
            (log_dir / (variant + "-chapter-probe.log")).write_text(warning)
            if result.returncode:
                raise RuntimeError("Independent chapter variant could not be probed")
            # Preserve the standard no-decoder-for-metadata notice, but fail on
            # missing references, invalid durations, or any other diagnostic.
            notices = warning.splitlines()
            if any(not re.fullmatch(r"Unsupported codec with id 98314 for input stream \d+", line)
                   for line in notices):
                raise ValueError("Unexpected chapter diagnostic; inspect retained probe log")
            chapters = json.loads(result.stdout).get("chapters", [])
            if [item.get("tags", {}).get("title") for item in chapters] != titles:
                raise ValueError("Independent chapter titles do not match scene manifest")
            for chapter, scene in zip(chapters, scenes):
                if abs(float(chapter["start_time"]) - scene["start_seconds"]) > .002:
                    raise ValueError("Chapter seek time does not match scene manifest")
            diagnostics[variant] = {"chapters": len(chapters), "titles_and_seek_times_match": True,
                                    "retained_probe_notices": notices}
    return {"passed": True, "movie_timescale": movie_timescale,
            "quicktime_track_id": qt_tracks[0][1], "quicktime_samples": qt_tracks[0][2],
            "nero_chapter_atom": True, "independent_variants": diagnostics,
            "ffprobe_metadata_notice": "BIN_DATA codec98314 is chapter metadata, not an audiovisual decoder failure"}


def render_video(args, script_path, capture_map, key):
    document = load_script(script_path)
    name = script_path.stem
    if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
        raise ValueError("Script basename must be filename-safe")
    folder = args.output_dir / name
    folder.mkdir(parents=True, exist_ok=True)
    for directory in ("frames", "clips", "logs"):
        (folder / directory).mkdir(exist_ok=True)
    renderer = Renderer(capture_map, logo=args.logo,
                        review=args.preview_only or args.visual_only, voice_kind=args.voice_kind)
    manifest = {"schema_version": 1, "created_at_utc": utc_now(), "title": document.get("title", name),
                "script": str(script_path), "script_sha256": digest(script_path),
                "logo_sha256": digest(args.logo), "resolution": [W, H], "fps": args.fps,
                "status": "storyboard_review" if args.preview_only else "visual_review_no_narration" if args.visual_only else "rendering",
                "voice_disclosure": "AI-generated narration" if args.voice_kind == "ai" else "Supplied narration",
                "caption_timing": "Text distributed within measured audio duration; review word-level sync before publishing.",
                "tts_payload_scope": "reviewed scene narration only; no screenshots, evidence, configs or credentials",
                "scene_gap_seconds": getattr(args, "scene_gap", 1.0),
                "tts_instructions_sha256": hashlib.sha256(INSTRUCTIONS.encode()).hexdigest(),
                "scenes": [], "warnings": []}
    frames = []
    offset, srt_cues, clips = 0.0, [], []
    for index, scene in enumerate(document["scenes"]):
        frame = folder / "frames" / f"{index + 1:03d}-{scene['id']}.png"
        item = {"id": scene["id"], "title": scene["title"], "evidence_file": scene.get("evidence_file"),
                "config_keys": scene.get("config_keys", []), "narration_characters": len(scene["narration"])}
        item.update(renderer.render(scene, index, len(document["scenes"]), document.get("title", name), frame))
        frames.append(frame)
        if not args.preview_only:
            audio = args.voice_dir / name / (scene["id"] + ".wav")
            if not audio.exists():
                direct = args.voice_dir / (scene["id"] + ".wav")
                if direct.exists():
                    audio = direct
            if args.visual_only:
                duration, audio_duration = args.visual_duration, 0.0
                item["voice_source"] = "none_visual_review"
            else:
                if args.tts:
                    item["voice_source"] = synthesize(scene["narration"], audio, key, args.voice)
                elif not audio.is_file():
                    raise ValueError(f"Missing narration WAV for {scene['id']}; provide --voice-dir or explicitly configure --tts. No OS voice is substituted.")
                else:
                    item["voice_source"] = "supplied_wav"
                info = probe(audio)
                if not any(stream.get("codec_type") == "audio" for stream in info["streams"]):
                    raise ValueError("Supplied WAV has no audio stream")
                audio_duration = info["duration_seconds"]
                if audio_duration > 900:
                    raise ValueError("A single narration scene exceeds 15 minutes")
                duration = audio_duration + getattr(args, "scene_gap", 1.0)
                item.update({"audio": str(audio), "audio_sha256": digest(audio), "audio_duration_seconds": audio_duration})
            clip = folder / "clips" / f"{index + 1:03d}-{scene['id']}.mp4"
            command = ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-threads", "2",
                       "-loop", "1", "-framerate", "1", "-i", frame]
            if not args.visual_only:
                command += ["-i", audio]
            command += ["-vf", f"fps={args.fps},format=yuv420p", "-c:v", "libx264", "-preset", "veryfast",
                        "-tune", "stillimage", "-crf", "20", "-threads", "2"]
            if not args.visual_only:
                command += ["-c:a", "aac", "-b:a", "160k", "-ac", "2", "-ar", "48000",
                            "-af", "alimiter=limit=0.891:level=0,apad"]
            command += ["-t", f"{duration:.6f}", "-movflags", "+faststart", clip]
            run(command, timeout=max(180, int(duration * 5)), log=folder / "logs" / f"{scene['id']}.log")
            actual_duration = probe(clip)["duration_seconds"]
            item.update({"start_seconds": round(offset, 6), "duration_seconds": actual_duration,
                         "end_seconds": round(offset + actual_duration, 6), "clip": str(clip)})
            if not args.visual_only:
                chunks = caption_chunks(scene["narration"])
                length = sum(len(chunk) for chunk in chunks)
                cursor = offset
                for chunk in chunks:
                    cue_duration = audio_duration * len(chunk) / max(length, 1)
                    srt_cues.append(f"{len(srt_cues) + 1}\n{srt_time(cursor)} --> {srt_time(cursor + cue_duration)}\n" + "\n".join(textwrap.wrap(chunk, width=44)) + "\n")
                    cursor += cue_duration
            offset += actual_duration
            clips.append(clip)
        manifest["scenes"].append(item)
        manifest["warnings"] = renderer.warnings
        write_json(folder / "manifest.json", manifest)
        print(f"{name}: scene {index + 1}/{len(document['scenes'])} {scene['id']} ready", flush=True)
    sheets = []
    for first in range(0, len(frames), 24):
        sheet = folder / f"contact-sheet-{first // 24 + 1:02d}.jpg"
        renderer.contact_sheet(frames[first:first + 24], sheet, document.get("title", name))
        sheets.append(str(sheet))
    preview = folder / "storyboard.html"
    preview.write_text("<!doctype html><html><head><meta charset='utf-8'><title>Storyboard review</title><style>body{background:#09111f;color:#edf4fc;font:18px system-ui;margin:32px}img{width:100%;max-width:1280px}section{margin:30px 0}p{max-width:1100px;line-height:1.6}</style></head><body><h1>STORYBOARD REVIEW — narration pending</h1>" + "".join(
        f"<section><h2>{html.escape(scene['title'])}</h2><img src='frames/{frame.name}' alt='{html.escape(scene['title'],quote=True)}'><p>{html.escape(scene['narration'])}</p></section>"
        for scene, frame in zip(document["scenes"], frames)) + "</body></html>")
    manifest.update({"contact_sheets": sheets, "storyboard": str(preview), "warnings": renderer.warnings})
    if not args.preview_only:
        concat = folder / "concat.txt"
        concat.write_text("".join(f"file 'clips/{clip.name}'\n" for clip in clips))
        chapters = folder / "chapters.ffmetadata"
        chapters.write_text(";FFMETADATA1\ntitle=" + metadata_escape(document.get("title", name)) + "\n" + "".join(
            f"[CHAPTER]\nTIMEBASE=1/1000\nSTART={round(scene['start_seconds'] * 1000)}\nEND={round(scene['end_seconds'] * 1000)}\ntitle={metadata_escape(scene['title'])}\n"
            for scene in manifest["scenes"]))
        srt = folder / "captions.srt"
        srt.write_text("\n".join(srt_cues))
        final = folder / (name + ("-VISUAL-REVIEW-NO-NARRATION.mp4" if args.visual_only else ".mp4"))
        command = ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-threads", "2",
                   "-f", "concat", "-safe", "1", "-i", concat.name, "-i", chapters.name]
        if not args.visual_only:
            command += ["-i", srt.name]
        command += ["-map", "0:v:0"]
        if not args.visual_only:
            command += ["-map", "0:a:0", "-map", "2:0", "-c:s", "mov_text", "-metadata:s:s:0", "language=eng"]
        command += ["-map_metadata", "1", "-map_chapters", "1", "-c:v", "copy"]
        if not args.visual_only:
            command += ["-c:a", "copy"]
        # FFmpeg9 auto-selects a 192MHz movie clock for the mixed video/audio/
        # subtitle timebases. Long QuickTime chapter samples then overflow.
        command += ["-movie_timescale", "1000", "-movflags", "+faststart", final.name]
        run(command, cwd=folder, timeout=max(180, int(offset)), log=folder / "logs/final-mux.log")
        info = probe(final)
        video = next(stream for stream in info["streams"] if stream.get("codec_type") == "video")
        assert video["codec_name"] == "h264" and video["width"] == W and video["height"] == H
        if not args.visual_only:
            assert any(s.get("codec_name") == "aac" for s in info["streams"])
            assert any(s.get("codec_name") == "mov_text" for s in info["streams"])
        assert abs(info["duration_seconds"] - offset) <= max(1.0, len(clips) * .08)
        run(["ffmpeg", "-hide_banner", "-loglevel", "warning", "-threads", "2", "-i", final,
             "-map", "0:v:0", "-map", "0:a:0?", "-f", "null", "-"],
            timeout=max(180, int(offset * 2)), log=folder / "logs/decode-validation.log")
        if (folder / "logs/decode-validation.log").read_text().strip():
            raise ValueError("Audiovisual decode emitted diagnostics; inspect retained log")
        chapter_validation = validate_chapters(final, manifest["scenes"], folder / "logs")
        manifest.update({"status": "visual_review_no_narration" if args.visual_only else "rendered_requires_editorial_review",
                         "video": str(final), "video_sha256": digest(final), "duration_seconds": info["duration_seconds"],
                         "captions": str(srt) if not args.visual_only else None,
                         "chapters": str(chapters), "validation": {"passed": True, "full_decode": True,
                         "video_codec": "h264", "audio_codec": "none" if args.visual_only else "aac",
                         "embedded_subtitles": not args.visual_only,
                         "chapters": chapter_validation}})
    write_json(folder / "manifest.json", manifest)
    return manifest


def main():
    global INSTRUCTIONS
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--script", action="append", type=Path, help="repeat for selected scene JSON; default both production scripts")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "media/output")
    parser.add_argument("--capture-map", type=Path, default=ROOT / "media/captures/map.json")
    parser.add_argument("--voice-dir", type=Path, default=ROOT / "media/voice")
    parser.add_argument("--logo", type=Path, default=ROOT / "crates/sentinel-report/assets/synapcores-logo.png")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--preview-only", action="store_true", help="local PNG frames/contact sheets/HTML; no audio or network needed")
    mode.add_argument("--visual-only", action="store_true", help="clearly marked silent review MP4, never a final narrated deliverable")
    parser.add_argument("--visual-duration", type=float, default=6, help="seconds per silent review scene, 2..20")
    parser.add_argument("--scene-gap", type=float, default=1.0,
                        help="hold after each measured narration, 0..10 seconds; legacy default 1")
    parser.add_argument("--tts", action="store_true", help="explicitly generate missing narration via OpenAI using a configured key")
    parser.add_argument("--api-key-file", type=Path, help="owner-controlled mode-0600 credential file; value never logged")
    parser.add_argument("--tts-instructions-file", type=Path,
                        help="reviewed UTF-8 voice direction, at most 4096 bytes; included in cache fingerprint")
    parser.add_argument("--voice", choices=["coral", "marin", "cedar", "alloy", "ash", "ballad", "echo", "fable", "onyx", "nova", "sage", "shimmer", "verse"], default=VOICE)
    parser.add_argument("--voice-kind", choices=["ai", "human"], default="ai", help="disclosure for supplied WAV; OpenAI always requires ai")
    parser.add_argument("--fps", type=int, default=24)
    args = parser.parse_args()
    if not 2 <= args.visual_duration <= 20 or not 1 <= args.fps <= 60:
        parser.error("visual-duration must be 2..20 and fps must be 1..60")
    if not math.isfinite(args.scene_gap) or not 0 <= args.scene_gap <= 10:
        parser.error("scene-gap must be a finite value in 0..10 seconds")
    if args.tts and (args.preview_only or args.visual_only or args.voice_kind != "ai"):
        parser.error("--tts requires final AI-narrated mode, never preview/visual-only/human mode")
    if args.api_key_file and not args.tts:
        parser.error("--api-key-file is only used with explicit --tts")
    if sys.flags.optimize:
        parser.error("Run without Python optimization; validation assertions are required")
    for tool in ("ffmpeg", "ffprobe"):
        if not shutil.which(tool):
            parser.error(f"{tool} must be installed locally")
    args.output_dir, args.voice_dir, args.logo = args.output_dir.resolve(), args.voice_dir.resolve(), args.logo.resolve()
    scripts = [p.resolve() for p in (args.script or [ROOT / "media/production/first-run.json", ROOT / "media/production/features.json"])]
    capture_map = json.loads(args.capture_map.read_text()) if args.capture_map.is_file() else {}
    try:
        INSTRUCTIONS = load_tts_instructions(args.tts_instructions_file)
        key = read_key(args.api_key_file) if args.tts else None
        results = [render_video(args, script, capture_map, key) for script in scripts]
        write_json(args.output_dir / "production-manifest.json", {"created_at_utc": utc_now(),
                    "final_narrated_videos": not (args.preview_only or args.visual_only),
                    "videos": [{k: value[k] for k in ("title", "status", "video", "duration_seconds", "warnings") if k in value} for value in results]})
        print("Rendered local outputs: " + str(args.output_dir))
        return 0
    except (OSError, ValueError, RuntimeError, AssertionError, subprocess.TimeoutExpired) as error:
        # Request/authentication objects and remote response bodies are never printed.
        print(f"Render failed: {type(error).__name__}: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
