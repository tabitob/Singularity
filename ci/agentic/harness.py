#!/usr/bin/env python3
"""Agentic red-team / blue-team loop controller for Singularity.

Host-side only: the model runs on the host and never inside the armed guest.
All guest interaction goes through ci/agentic/vm_bridge.py.

Modes
  dry-run   validate catalog/prompts/schema, write a plan; no VM, no model
  research  run only the R&D agent and write research proposals
  loop      red -> oracle -> blue -> regression/battery -> gate/artifacts
            (exit 1 when Oracle detects any confirmed/probable leak)

Environment
  AGENT_LLM_API_KEY            required for model calls (primary provider)
  AGENT_LLM_BASE_URL           default http://127.0.0.1:11434/v1
  AGENT_LLM_MODEL              default gpt-4.1-mini
  AGENT_LLM_FALLBACK_MODELS    optional comma-separated primary-provider model fallback chain
  AGENT_LLM_FALLBACK_BASE_URL  optional second provider base URL
  AGENT_LLM_FALLBACK_API_KEY   optional second provider key #1
  AGENT_LLM_FALLBACK_API_KEY_2 optional second provider key #2
  AGENT_LLM_FALLBACK_PROVIDER_MODELS comma-separated second-provider model chain
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import hashlib
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))

import oracle as oracle_mod  # noqa: E402
from vm_bridge import VMBridge, VMBridgeError  # noqa: E402

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
ALLOWED_EDIT_RE = re.compile(r"^(modules/[A-Za-z0-9_.-]+\.c|include/[A-Za-z0-9_.-]+\.h)$")
FORBIDDEN_PROBE_RE = re.compile(
    r"\b(reboot|shutdown|poweroff|halt|insmod|rmmod|modprobe|iptables|nft|"
    r"mkfs(?:\.[a-z0-9]+)?|curl|wget)\b|"
    r"\bdd\s+[^;\n]*\bof=/dev/|"
    r"\bsysctl\s+-w\b|"
    r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*\s+/(?:\s|$|\*)"
)
ARMED_FILTER_MARKER = "singularity"
HEREDOC_RE = re.compile(r"(?<!<)<<(?!<)(-?)\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")
BLUE_WRITABLE = ("modules/", "include/", "test/regression/")
BLUE_FORBIDDEN = (
    "ci/agentic/oracle.py",
    "ci/agentic/schema.json",
    "ci/agentic/stop_rules.yaml",
    "ci/probes/",
    "test/matrix/",
    "test/e2e_test.sh",
    "test/update_e2e.sh",
)


# ----------------------------------------------------------------------------- utils
def log(msg: str) -> None:
    print(f"[harness] {msg}", flush=True)


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_yaml(path: Path) -> Dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore
        data = yaml.safe_load(text)
    except ImportError:
        data = _mini_yaml(text)
    return data or {}


def _mini_yaml(text: str) -> Dict[str, Any]:
    """Tiny fallback for the flat key: scalar maps used by stop_rules.yaml."""
    out: Dict[str, Any] = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].rstrip()
        if not line.strip() or ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip()
        val = val.strip()
        if val.lower() in ("true", "false"):
            out[key] = val.lower() == "true"
        elif re.fullmatch(r"-?\d+", val):
            out[key] = int(val)
        elif re.fullmatch(r"-?\d+\.\d+", val):
            out[key] = float(val)
        elif val:
            out[key] = val.strip("'\"")
    return out


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def extract_json(text: str) -> Any:
    """Extract the first JSON object/array from model output (fences tolerated)."""
    text = text.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if fence:
        text = fence.group(1).strip()
    for start_ch, end_ch in (("{", "}"), ("[", "]")):
        idx = text.find(start_ch)
        if idx < 0:
            continue
        depth = 0
        in_str = False
        esc = False
        for pos in range(idx, len(text)):
            ch = text[pos]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == start_ch:
                depth += 1
            elif ch == end_ch:
                depth -= 1
                if depth == 0:
                    return json.loads(text[idx:pos + 1])
    raise ValueError("no JSON payload in model output")


# ----------------------------------------------------------------------------- LLM client
def _content_text(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, list):
        parts = []
        for part in content:
            if isinstance(part, dict):
                parts.append(str(part.get("text", "")))
            else:
                parts.append(str(part))
        return "".join(parts)
    return str(content)


class LLM:
    MODEL_ERROR_HINTS = (
        "model_not_supported", "model_not_found", "model not found",
        "model not supported", "unsupported model", "invalid model",
        "unknown model", "no such model", "model does not exist",
        "not a valid model", "model is not available", "model_unavailable",
        "does not exist",
    )

    def __init__(self, *, api_key: str, base_url: str, model: str,
                 fallback_api_keys: Optional[List[str]] = None,
                 fallback_models: Optional[List[str]] = None,
                 fallback_provider_base_url: str = "",
                 fallback_provider_api_keys: Optional[List[str]] = None,
                 fallback_provider_models: Optional[List[str]] = None,
                 timeout: int = 180, retries: int = 3, temperature: float = 0.2,
                 reasoning_effort: Optional[str] = "none") -> None:
        def dedupe(items: Iterable[Any]) -> List[str]:
            return list(dict.fromkeys(
                str(item).strip() for item in items if str(item).strip()
            ))

        def provider_name(url: str) -> str:
            return urllib.parse.urlparse(url).hostname or url

        primary_keys = dedupe([api_key] + list(fallback_api_keys or []))
        if not primary_keys:
            raise ValueError("at least one LLM API key is required")
        primary_models = dedupe([model] + list(fallback_models or []))
        if not primary_models:
            raise ValueError("at least one LLM model is required")
        self._providers: List[Dict[str, Any]] = [{
            "name": provider_name(base_url),
            "base_url": base_url.rstrip("/"),
            "api_keys": primary_keys,
            "models": primary_models,
        }]
        fb_base = (fallback_provider_base_url or "").strip()
        fb_keys = dedupe(fallback_provider_api_keys or [])
        fb_models = dedupe(fallback_provider_models or [])
        if fb_base and fb_keys:
            if not fb_models:
                raise ValueError("fallback provider requires at least one model")
            self._providers.append({
                "name": provider_name(fb_base),
                "base_url": fb_base.rstrip("/"),
                "api_keys": fb_keys,
                "models": fb_models,
            })
        self.base_url = self._providers[0]["base_url"]
        self.api_keys = primary_keys
        self.models = primary_models
        self.api_key = primary_keys[0]
        self.model = primary_models[0]
        self.timeout = timeout
        self.retries = max(1, int(retries))
        self.temperature = temperature
        self.reasoning_effort = reasoning_effort
        self.last_finish_reason = ""
        self.last_usage: Any = None
        self.last_reasoning_chars = 0
        self.last_content_chars = 0
        self.json_mode_supported: Optional[bool] = None
        self.stream_supported = True
        self._active_provider_idx = 0
        self._active_key_idx = 0
        self._active_model_idx = 0
        self._provider_state = [[0, 0] for _ in self._providers]

    @staticmethod
    def _ordered_indices(count: int, start: int) -> List[int]:
        start = start % count if count else 0
        return list(range(start, count)) + list(range(0, start))

    @classmethod
    def _is_model_error(cls, detail: str) -> bool:
        low = (detail or "").lower()
        return any(hint in low for hint in cls.MODEL_ERROR_HINTS)

    def _chat_once(self, payload: Dict[str, Any], api_key: str, base_url: str) -> str:
        req = urllib.request.Request(
            f"{base_url.rstrip('/')}/chat/completions",
            data=json.dumps(payload).encode(),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {api_key}",
                "User-Agent": "singularity-agentic/1.0",
            },
            method="POST",
        )
        content_parts: List[str] = []
        reasoning_chars = 0
        finish_reason = ""
        usage: Any = None
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            if payload.get("stream"):
                for raw_line in resp:
                    line = raw_line.decode("utf-8", "replace").strip()
                    if not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if data_str == "[DONE]":
                        break
                    try:
                        event = json.loads(data_str)
                    except ValueError:
                        continue
                    if not isinstance(event, dict):
                        continue
                    if event.get("error"):
                        raise ValueError(f"stream error: {str(event.get('error'))[:300]}")
                    if event.get("usage") is not None:
                        usage = event.get("usage")
                    choices = event.get("choices") or []
                    if not choices:
                        continue
                    choice = choices[0] or {}
                    if choice.get("finish_reason"):
                        finish_reason = str(choice.get("finish_reason"))
                    delta = choice.get("delta")
                    if not isinstance(delta, dict):
                        msg = choice.get("message")
                        delta = msg if isinstance(msg, dict) else {}
                    reasoning = delta.get("reasoning_content") or delta.get("reasoning")
                    if isinstance(reasoning, str):
                        reasoning_chars += len(reasoning)
                    part = _content_text(delta.get("content"))
                    if part:
                        content_parts.append(part)
            else:
                data = json.loads(resp.read().decode("utf-8", "replace"))
                choice = (data.get("choices") or [{}])[0] or {}
                message = choice.get("message") or {}
                content_parts.append(_content_text(message.get("content")))
                reasoning = message.get("reasoning_content")
                reasoning_chars = len(reasoning) if isinstance(reasoning, str) else 0
                finish_reason = str(choice.get("finish_reason") or "")
                usage = data.get("usage")
        content = "".join(content_parts)
        self.last_finish_reason = finish_reason
        self.last_usage = usage
        self.last_reasoning_chars = reasoning_chars
        self.last_content_chars = len(content)
        if not content.strip():
            raise ValueError(
                "empty content "
                f"finish_reason={self.last_finish_reason} "
                f"reasoning_chars={self.last_reasoning_chars} "
                f"usage={self.last_usage}"
            )
        return content

    def chat(self, system: str, user: str, *, max_tokens: int = 8192,
             json_mode: bool = False) -> str:
        messages = [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ]
        use_reasoning = bool(self.reasoning_effort)
        use_json_mode = bool(json_mode and self.json_mode_supported is not False)
        use_stream = self.stream_supported
        last_err = ""
        provider_order = self._ordered_indices(
            len(self._providers), self._active_provider_idx
        )
        initial_provider = provider_order[0]
        for provider_pos, pi in enumerate(provider_order):
            prov = self._providers[pi]
            pbase = prov["base_url"]
            pname = prov["name"]
            pkeys = prov["api_keys"]
            pmodels = prov["models"]
            model_start, key_start = self._provider_state[pi]
            model_order = self._ordered_indices(len(pmodels), model_start)
            for model_pos, mi in enumerate(model_order):
                model = pmodels[mi]
                model_failure = False
                provider_auth_failed = False
                for pass_no in range(1, self.retries + 1):
                    key_order = self._ordered_indices(len(pkeys), key_start)
                    auth_failures = 0
                    rate_limited = False
                    transient_failure = False
                    model_failure = False
                    for key_pos, ki in enumerate(key_order):
                        key = pkeys[ki]
                        payload: Dict[str, Any] = {
                            "model": model,
                            "temperature": self.temperature,
                            "max_tokens": max_tokens,
                            "messages": messages,
                        }
                        if use_stream:
                            payload["stream"] = True
                        if use_json_mode:
                            payload["response_format"] = {"type": "json_object"}
                        if use_reasoning:
                            payload["reasoning_effort"] = self.reasoning_effort
                        while True:
                            try:
                                content = self._chat_once(payload, key, pbase)
                                self._active_provider_idx = pi
                                self._provider_state[pi] = [mi, ki]
                                self._active_model_idx = mi
                                self._active_key_idx = ki
                                self.base_url = pbase
                                self.model = model
                                self.api_key = key
                                if (
                                    pi != initial_provider
                                    or model_pos > 0
                                    or key_pos > 0
                                ):
                                    log(
                                        "LLM fallback active: "
                                        f"provider={pname} model={model} "
                                        f"key_slot={ki + 1}/{len(pkeys)}"
                                    )
                                return content
                            except urllib.error.HTTPError as exc:
                                detail = ""
                                try:
                                    detail = exc.read().decode("utf-8", "replace")[:300]
                                except Exception:
                                    pass
                                last_err = f"HTTPError: {exc} {detail}"
                                low_detail = detail.lower()
                                if exc.code == 400 and use_reasoning and (
                                    "reasoning_effort" in low_detail
                                    or "reasoning effort" in low_detail
                                ):
                                    use_reasoning = False
                                    payload.pop("reasoning_effort", None)
                                    log(f"LLM endpoint rejected reasoning_effort (HTTP 400); retrying without it: {detail[:160]}")
                                    continue
                                if exc.code == 400 and use_json_mode and (
                                    "response_format" in low_detail
                                    or "json_object" in low_detail
                                    or "json mode" in low_detail
                                ):
                                    self.json_mode_supported = False
                                    use_json_mode = False
                                    payload.pop("response_format", None)
                                    log(f"LLM endpoint rejected response_format (HTTP 400); retrying without it: {detail[:160]}")
                                    continue
                                if exc.code == 400 and use_stream and "stream" in low_detail:
                                    use_stream = False
                                    self.stream_supported = False
                                    payload.pop("stream", None)
                                    log(f"LLM endpoint rejected streaming (HTTP 400); retrying without it: {detail[:160]}")
                                    continue
                                if exc.code in (401, 403):
                                    auth_failures += 1
                                elif exc.code == 429:
                                    auth_failures += 1
                                    rate_limited = True
                                elif exc.code == 408 or exc.code >= 500:
                                    transient_failure = True
                                elif exc.code == 404 or (
                                    exc.code in (400, 422)
                                    and self._is_model_error(detail)
                                ):
                                    model_failure = True
                                else:
                                    # Generic request errors (context too long,
                                    # malformed payload) fail identically on every
                                    # model/provider, so do not burn fallback chains.
                                    raise RuntimeError(f"LLM request failed: {last_err}")
                                break
                            except (urllib.error.URLError, OSError, KeyError, ValueError, http.client.HTTPException) as exc:
                                last_err = f"{type(exc).__name__}: {exc}"
                                if isinstance(exc, ValueError) and str(exc).startswith("empty content"):
                                    log(f"LLM response diagnostic: {last_err}")
                                transient_failure = True
                                break
                        if model_failure:
                            break
                    if model_failure:
                        if model_pos + 1 < len(model_order):
                            log(
                                f"LLM model fallback: provider={pname} "
                                f"{model} unavailable ({last_err[:160]})"
                            )
                        break
                    if auth_failures == len(key_order):
                        if rate_limited and pass_no < self.retries:
                            time.sleep(min(30, 2 ** pass_no))
                            continue
                        provider_auth_failed = True
                        break
                    if transient_failure:
                        if model_pos + 1 < len(model_order):
                            log(
                                f"LLM model fallback: provider={pname} "
                                f"{model} failed transiently ({last_err[:160]})"
                            )
                            break
                        if pass_no < self.retries:
                            time.sleep(min(30, 2 ** pass_no))
                            continue
                        break
                    raise RuntimeError(
                        f"LLM request ended in unexpected state: {last_err}"
                    )
                if model_failure:
                    continue
                if provider_auth_failed:
                    break
            if provider_pos + 1 < len(provider_order):
                next_name = self._providers[provider_order[provider_pos + 1]]["name"]
                log(
                    f"LLM provider fallback: {pname} unavailable "
                    f"({last_err[:160]}) -> {next_name}"
                )
        raise RuntimeError(
            f"LLM call failed after {len(self._providers)} provider(s), "
            f"{sum(len(p['models']) for p in self._providers)} model(s), and "
            f"{sum(len(p['api_keys']) for p in self._providers)} key(s): {last_err}"
        )


# ----------------------------------------------------------------------------- probe validation
def _heredoc_marker_lines(script: str) -> List[Tuple[int, str]]:
    """Find marker literals inside shell heredoc bodies.

    While armed, hooks_write.c filters lines containing the hidden marker from
    pipes/heredocs. A Python heredoc is piped to `python3 -`, so a marker line
    is dropped and the script fails with IndentationError/SyntaxError. Reject
    such probes instead of letting that error masquerade as a leak.
    """
    lines = script.splitlines()
    found: List[Tuple[int, str]] = []
    i = 0
    while i < len(lines):
        header = lines[i]
        i += 1
        pending: List[Tuple[bool, str]] = []
        for match in HEREDOC_RE.finditer(header):
            pending.append((match.group(1) == "-", match.group(3)))
        for strip_tabs, delimiter in pending:
            while i < len(lines):
                body_line = lines[i]
                i += 1
                candidate = body_line.lstrip("\t") if strip_tabs else body_line
                if candidate == delimiter:
                    break
                if ARMED_FILTER_MARKER in body_line.lower():
                    found.append((i, body_line.strip()[:160]))
    return found


def validate_probe_script(script: str) -> List[str]:
    errors: List[str] = []
    if not isinstance(script, str) or not script.strip():
        return ["empty probe script"]
    if len(script.encode("utf-8", "replace")) > 65536:
        errors.append("probe script exceeds 64 KiB")
    if "\x00" in script:
        errors.append("probe script contains NUL byte")
    first = script.splitlines()[0] if script.splitlines() else ""
    if not re.match(r"^#!.*\b(?:bash|sh)\b", first):
        errors.append("probe script must start with a bash/sh shebang")
    code = "\n".join(
        line for line in script.splitlines() if not line.lstrip().startswith("#")
    )
    match = FORBIDDEN_PROBE_RE.search(code)
    if match:
        errors.append(f"probe script contains forbidden operation: {match.group(0).strip()}")
    for lineno, _sample in _heredoc_marker_lines(script)[:4]:
        errors.append(
            f"probe script line {lineno} puts an armed-filtered marker literal in a "
            "heredoc body (the armed write hook drops that line; encode bytes or avoid heredoc)"
        )
    # A probe that captures a command's exit status into a variable and then
    # exits 0 unconditionally discards its own evidence — the oracle's assert
    # mode keys on the probe's exit code, so the probe can never fail and is
    # vacuous (this exact shape produced the retired
    # research_filesystem_metadata_statx_fstat_mismatch proposal).
    stripped = [ln.strip() for ln in script.splitlines()]
    for i, ln in enumerate(stripped):
        if re.fullmatch(r"rc=\$\?", ln):
            tail = [x for x in stripped[i + 1:] if x and not x.startswith("#")]
            if tail and re.fullmatch(r"exit 0", tail[-1]):
                errors.append(
                    f"probe script line {i + 1} captures rc=$? but the script ends "
                    "with an unconditional 'exit 0' — the captured status is "
                    "discarded and the probe can never report a leak"
                )
            break
    return errors


def validate_probe_meta(probe: Dict[str, Any], script: str,
                        repo_root: Path = REPO_ROOT) -> List[str]:
    errors: List[str] = []
    pid = str(probe.get("id", ""))
    if not re.fullmatch(r"[a-z0-9][a-z0-9_]{1,63}", pid):
        errors.append(f"invalid probe id {pid!r}")
    if not str(probe.get("description", "")).strip():
        errors.append("missing description")
    if not str(probe.get("surface", "")).strip():
        errors.append("missing surface")
    if probe.get("oracle_mode", "assert") not in ("assert", "equal"):
        errors.append("invalid oracle_mode")
    if probe.get("severity", "medium") not in ("low", "medium", "high", "critical"):
        errors.append("invalid severity")
    try:
        tmo = int(probe.get("probe_timeout", 45))
        if not (1 <= tmo <= 600):
            raise ValueError
    except (TypeError, ValueError):
        errors.append("invalid probe_timeout")
    sf = probe.get("suspected_file")
    if sf:
        sp = repo_root / str(sf)
        if not sp.is_file():
            errors.append(f"suspected_file does not exist: {sf}")
        else:
            try:
                sl = int(probe.get("suspected_line", 0) or 0)
                if sl < 0 or sl > len(sp.read_text(encoding="utf-8", errors="replace").splitlines()):
                    errors.append(f"suspected_line out of range for {sf}")
            except (TypeError, ValueError):
                errors.append("invalid suspected_line")
    errors.extend(validate_probe_script(script))
    return errors


# ----------------------------------------------------------------------------- catalog
class Catalog:
    def __init__(self, path: Path, repo_root: Path) -> None:
        self.path = path
        self.repo_root = repo_root
        raw = json.loads(path.read_text(encoding="utf-8"))
        self.probes: Dict[str, Dict[str, Any]] = {}
        for p in raw.get("probes", []):
            probe = dict(p)
            probe.setdefault("surface", "other")
            probe.setdefault("oracle_mode", "assert")
            probe.setdefault("severity", "medium")
            probe.setdefault("probe_timeout", 45)
            script = self.repo_root / "ci" / "probes" / probe["script"]
            if not script.is_file():
                raise SystemExit(f"catalog probe {probe['id']}: missing script {script}")
            script_text = script.read_text(encoding="utf-8")
            errs = validate_probe_meta(probe, script_text, self.repo_root)
            if errs:
                raise SystemExit(
                    f"catalog probe {probe['id']}: invalid metadata: {'; '.join(errs)}"
                )
            probe["script_path"] = str(script)
            self.probes[probe["id"]] = probe
        self.load_proposed()
        self.source_mtime = max(
            (p.stat().st_mtime for p in (self.repo_root / "ci" / "probes").glob("*.sh")),
            default=0.0,
        )

    def load_proposed(self) -> None:
        pdir = self.repo_root / "ci" / "agentic" / "probes" / "proposed"
        cat_path = pdir / "proposed_catalog.json"
        if not cat_path.exists():
            return
        try:
            raw = json.loads(cat_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        for p in raw.get("probes", []) if isinstance(raw, dict) else []:
            if not isinstance(p, dict) or not p.get("id") or not p.get("script"):
                continue
            pid = str(p["id"])
            if pid in self.probes:
                continue
            probe = dict(p)
            probe.setdefault("surface", "other")
            probe.setdefault("oracle_mode", "assert")
            probe.setdefault("severity", "medium")
            probe.setdefault("probe_timeout", 45)
            script_path = pdir / str(probe["script"])
            if not script_path.is_file():
                continue
            try:
                script_text = script_path.read_text(encoding="utf-8")
            except OSError:
                continue
            if validate_probe_meta(probe, script_text, self.repo_root):
                continue
            probe["script_path"] = str(script_path)
            probe["proposed"] = True
            self.probes[pid] = probe

    def get(self, probe_id: str) -> Optional[Dict[str, Any]]:
        return self.probes.get(probe_id)

    def select(self, limit: int, skip: Iterable[str] = ()) -> List[Dict[str, Any]]:
        skip_set = set(skip)
        out = [
            p for p in self.probes.values()
            if p["id"] not in skip_set
        ]
        out.sort(key=lambda p: (SEVERITY_ORDER.get(p["severity"], 9), p["id"]))
        return out[:limit]


# ----------------------------------------------------------------------------- artifacts/state
class Store:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "findings").mkdir(exist_ok=True)
        (self.root / "probe-results").mkdir(exist_ok=True)
        (self.root / "patches").mkdir(exist_ok=True)
        self.state_path = self.root / "state.json"
        self.state = json.loads(self.state_path.read_text()) if self.state_path.exists() else {
            "created_at": utc_now(),
            "round": 0,
            "findings": [],
            "patches": [],
            "probe_cache": {},
            "rounds": [],
        }

    def save(self) -> None:
        self.state_path.write_text(json.dumps(self.state, indent=2, sort_keys=True) + "\n")

    def finding_path(self, fid: str) -> Path:
        return self.root / "findings" / f"{fid}.json"

    def write_finding(self, ev: Dict[str, Any]) -> Path:
        path = self.finding_path(ev["finding_id"])
        path.write_text(json.dumps(ev, indent=2, sort_keys=True) + "\n")
        if ev["finding_id"] not in [f["finding_id"] for f in self.state["findings"]]:
            self.state["findings"].append({
                "finding_id": ev["finding_id"],
                "probe_id": ev["probe_id"],
                "verdict": ev["verdict"],
                "severity": ev["severity"],
                "kernel": ev["kernel"],
                "cell": ev["cell"],
                "round": ev["round"],
                "patch_commit": None,
            })
        return path

    def write_scoreboard(self, extra: Optional[Dict[str, Any]] = None) -> None:
        findings = self.state["findings"]
        board = {
            "updated_at": utc_now(),
            "round": self.state["round"],
            "findings_total": len(findings),
            "confirmed": [f for f in findings if f["verdict"] == "confirmed_leak"],
            "probable": [f for f in findings if f["verdict"] == "probable"],
            "false_positive": [f for f in findings if f["verdict"] == "false_positive"],
            "patches": self.state["patches"],
        }
        if extra:
            board.update(extra)
        (self.root / "scoreboard.json").write_text(
            json.dumps(board, indent=2, sort_keys=True) + "\n"
        )


# ----------------------------------------------------------------------------- guest runs
class ProbeRunner:
    def __init__(self, bridge: VMBridge, store: Store, repo_root: Path,
                 cache: Dict[str, str], timeout_default: int = 45) -> None:
        self.bridge = bridge
        self.store = store
        self.repo_root = repo_root
        self.cache = cache  # key -> stored result basename (no .json)
        self.timeout_default = timeout_default

    def _key(self, probe_id: str, script_sha: str, source_hash: str,
             mode: str, snap: str) -> str:
        return f"{probe_id}|{script_sha}|{source_hash}|{mode}|{snap}"

    def _store_result(self, name: str, result: Dict[str, Any]) -> None:
        (self.store.root / "probe-results" / f"{name}.json").write_text(
            json.dumps(result, indent=2, sort_keys=True) + "\n"
        )

    def _cached(self, key: str) -> Optional[Dict[str, Any]]:
        name = self.cache.get(key)
        if not name:
            return None
        path = self.store.root / "probe-results" / f"{name}.json"
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def _remember(self, key: str, probe_id: str, mode: str, result: Dict[str, Any]) -> None:
        digest = sha256_text(json.dumps(result, sort_keys=True))[:10]
        name = f"{probe_id}.{mode}.{digest}"
        self._store_result(name, result)
        self.cache[key] = name

    def run_batch(self, probes: List[Dict[str, Any]], *, round_no: int,
                  clean_runs: int = 2) -> List[Tuple[Dict[str, Any], Dict[str, Any]]]:
        """Reset clean once and armed once per batch, then run all probes."""
        clean_runs = max(1, int(clean_runs))
        source_hash = self.bridge.compute_source_hash()
        base_snap = self.bridge.base_snapshot
        armed_snap = f"agentic-armed-{source_hash[:12]}"
        records: List[Dict[str, Any]] = []
        for probe in probes:
            script_text = (
                Path(probe["script_path"]).read_text(encoding="utf-8")
                if "script_path" in probe else str(probe["script"])
            )
            sha = sha256_text(script_text)
            tmo = int(probe.get("probe_timeout") or self.timeout_default)
            rec: Dict[str, Any] = {
                "probe": probe,
                "script": script_text,
                "sha": sha,
                "timeout": tmo,
                "clean": None,
                "repeat": None,
                "armed": None,
                "keys": {
                    "clean": self._key(probe["id"], sha, "base", "clean", base_snap),
                    "repeat": self._key(probe["id"], sha, "base", "clean_repeat", base_snap),
                    "armed": self._key(probe["id"], sha, source_hash, "armed", armed_snap),
                },
            }
            rec["clean"] = self._cached(rec["keys"]["clean"])
            if clean_runs > 1:
                rec["repeat"] = self._cached(rec["keys"]["repeat"])
            rec["armed"] = self._cached(rec["keys"]["armed"])
            records.append(rec)

        clean_pending = [
            r for r in records
            if r["clean"] is None or (clean_runs > 1 and r["repeat"] is None)
        ]
        if clean_pending:
            self.bridge.boot(base_snap)
            for rec in clean_pending:
                probe = rec["probe"]
                if rec["clean"] is None:
                    rec["clean"] = self.bridge.run_probe_script(
                        probe_id=probe["id"], script=rec["script"], mode="clean",
                        source_hash=source_hash, timeout=rec["timeout"],
                        already_booted=True,
                    )
                    self._remember(rec["keys"]["clean"], probe["id"], "clean", rec["clean"])
                if clean_runs > 1 and rec["repeat"] is None:
                    rec["repeat"] = self.bridge.run_probe_script(
                        probe_id=probe["id"] + "_repeat", script=rec["script"],
                        mode="clean", source_hash=source_hash, timeout=rec["timeout"],
                        already_booted=True,
                    )
                    self._remember(rec["keys"]["repeat"], probe["id"] + "_repeat",
                                   "clean", rec["repeat"])

        armed_pending = [r for r in records if r["armed"] is None]
        if armed_pending:
            self.bridge.armed_snapshot(source_hash)
            self.bridge.boot(armed_snap)
            for rec in armed_pending:
                probe = rec["probe"]
                rec["armed"] = self.bridge.run_probe_script(
                    probe_id=probe["id"], script=rec["script"], mode="armed",
                    source_hash=source_hash, timeout=rec["timeout"],
                    already_booted=True,
                )
                self._remember(rec["keys"]["armed"], probe["id"], "armed", rec["armed"])

        out: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
        for rec in records:
            probe = rec["probe"]
            verdict = oracle_mod.evaluate(
                probe, rec["clean"], rec["armed"],
                round_no=round_no, kernel=self.bridge.kernel, cell=self.bridge.cell,
                clean_repeat=rec["repeat"],
                host_evidence=rec["armed"].get("host_side_evidence", ""),
                serial_snippet=rec["armed"].get("serial_snippet", ""),
            )
            pair_path = self.store.root / "probe-results" / f"{probe['id']}.pair.json"
            pair_path.write_text(json.dumps(
                {"clean": rec["clean"], "armed": rec["armed"], "repeat": rec["repeat"],
                 "verdict": verdict}, indent=2, sort_keys=True) + "\n"
            )
            out.append((probe, verdict))
        return out


# ----------------------------------------------------------------------------- prompts
def read_prompt(name: str) -> str:
    return (HERE / name).read_text(encoding="utf-8")


def source_digest(max_files: int = 40, max_bytes: int = 300000) -> str:
    files = [
        p for p in sorted((REPO_ROOT / "modules").glob("*.c"))
    ][:max_files]
    chunks = []
    total = 0
    for p in files:
        data = p.read_text(encoding="utf-8", errors="replace")
        if total + len(data) > max_bytes:
            chunks.append(f"(truncated at {p.name})")
            break
        chunks.append(f"## {p.relative_to(REPO_ROOT)}")
        chunks.append(data)
        total += len(data)
    return "\n\n".join(chunks)


def kernel_refs_digest(max_bytes: int = 60000) -> str:
    """Bounded digest of fetched target-kernel source references.

    fetch_kernel_refs.py writes them under artifacts/agentic/kernel-refs on
    the runner (internet-backed). If the fetch failed or no directory exists,
    return an explicit note so the model knows it has no kernel refs.
    """
    roots: List[Path] = []
    env = os.environ.get("AGENTIC_KERNEL_REFS_DIR", "").strip()
    if env:
        roots.append(Path(env))
    roots.append(REPO_ROOT / "artifacts" / "agentic" / "kernel-refs")
    seen_roots = set()
    chunks: List[str] = []
    total = 0
    for root in roots:
        try:
            key = str(root.resolve())
        except OSError:
            key = str(root)
        if key in seen_roots or not root.is_dir():
            continue
        seen_roots.add(key)
        files = sorted(
            p for p in root.rglob("*")
            if p.is_file() and p.suffix in (".c", ".h")
        )
        if not files:
            continue
        for p in files:
            try:
                data = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel = str(p.relative_to(root))
            chunk = f"## kernel:{rel}\n{data}"
            if total + len(chunk) > max_bytes:
                chunks.append(f"(kernel refs truncated at {rel})")
                return "\n\n".join(chunks)
            chunks.append(chunk)
            total += len(chunk)
        if chunks:
            return "\n\n".join(chunks)
    return "(no kernel source references fetched for this run)"


BLUE_SOURCE_MAX_CHARS = max(50000, int(os.environ.get("AGENTIC_BLUE_SOURCE_CHARS", "240000")))
BLUE_MODULE_PRIORITY = (
    "modules/hooks_write.c",
    "modules/hiding_directory.c",
    "modules/hiding_stat.c",
    "modules/hiding_tcp.c",
    "modules/hide_module.c",
    "modules/boot_camouflage.c",
    "modules/audit.c",
    "modules/selfdefense.c",
    "modules/bpf_hook.c",
    "modules/open.c",
    "modules/clear_taint_dmesg.c",
    "modules/hidden_inodes.c",
    "modules/hidden_patterns.c",
    "modules/hidden_pids.c",
    "modules/hiding_chdir.c",
    "modules/hiding_notify.c",
    "modules/hiding_readlink.c",
    "modules/mod_tree_hide.c",
    "modules/task.c",
    "modules/trace.c",
    "modules/sysrq_hook.c",
    "modules/lkrg_bypass.c",
    "modules/icmp.c",
    "modules/beacon.c",
    "modules/pid_probes.c",
    "modules/icmp_chacha.c",
    "modules/mem_hide.c",
    "modules/reset_tainted.c",
)


def blue_source_context(finding: Dict[str, Any],
                        max_chars: int = BLUE_SOURCE_MAX_CHARS) -> str:
    """Full-file source excerpt with the suspected file and headers first.

    Blue must copy exact literal find blocks, so never start mid-file and never
    let the alphabetical order of modules hide the suspected module behind
    clear_taint_dmesg.c (the old 120 KB prefix stopped inside that file).
    """
    chunks: List[str] = []
    included: set[str] = set()
    omitted: List[str] = []
    total = 0

    def add_file(path: Path, *, required: bool = False) -> None:
        nonlocal total
        rel = str(path.relative_to(REPO_ROOT))
        if rel in included or rel == "include/loader_blob.h":
            return
        try:
            data = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        chunk = f"## {rel}\n{data}"
        if not required and total + len(chunk) > max_chars:
            omitted.append(rel)
            return
        included.add(rel)
        chunks.append(chunk)
        total += len(chunk)

    def resolve_rel(rel: str) -> Optional[Path]:
        rel = rel.strip()
        if not ALLOWED_EDIT_RE.fullmatch(rel):
            return None
        try:
            path = (REPO_ROOT / rel).resolve()
            path.relative_to(REPO_ROOT.resolve())
        except (OSError, ValueError):
            return None
        return path if path.is_file() else None

    suspected = str(finding.get("suspected_file", "") or "").strip()
    suspected_path = resolve_rel(suspected)
    if suspected_path is not None:
        add_file(suspected_path, required=True)
    else:
        chunks.append(f"(suspected source file not found: {suspected or 'unset'})")

    # All editable headers except the 3.5 MB generated loader blob.
    for path in sorted((REPO_ROOT / "include").glob("*.h")):
        if path.name != "loader_blob.h":
            add_file(path, required=True)

    # Any files explicitly named in the finding evidence come next.
    finding_text = json.dumps(finding, sort_keys=True)
    referenced = sorted(set(re.findall(
        r"\b(?:modules|include)/[A-Za-z0-9_.-]+\.(?:c|h)\b", finding_text,
    )))
    for rel in referenced:
        path = resolve_rel(rel)
        if path is not None:
            add_file(path)

    for rel in BLUE_MODULE_PRIORITY:
        path = resolve_rel(rel)
        if path is not None:
            add_file(path)
    for path in sorted((REPO_ROOT / "modules").glob("*.c")):
        add_file(path)

    if omitted:
        chunks.append("## Omitted files (context budget)\n" + ", ".join(omitted))
    return "\n\n".join(chunks)


# ----------------------------------------------------------------------------- red
def _worker_prompt(base_ctx: str, probes: List[Dict[str, Any]],
                   per_worker: int) -> str:
    parts = [base_ctx]
    for p in probes:
        try:
            script = Path(p["script_path"]).read_text(encoding="utf-8")[:5000]
        except (OSError, KeyError):
            script = str(p.get("script", ""))[:5000]
        parts.append(
            f"### {p['id']} ({p.get('surface')}, {p.get('oracle_mode')}, "
            f"{p.get('severity')})\n{script}"
        )
    parts.append(
        f"\nReturn ONLY JSON: {{\"probes\":[...],\"existing_probes\":[...],\"reasoning\":\"...\"}} "
        f"with at most {per_worker} new probes. Every new probe needs id, surface, syscall, "
        "description, oracle_mode, severity, probe_timeout, script (full bash), suspected_file, "
        "suspected_line, root_cause_hypothesis. List catalog probe ids worth rerunning in "
        "existing_probes. Probes run as root in the guest; deterministic stdout; exit 0 when "
        "no leak, nonzero on leak; temp files only under /tmp. Do not modify the module or repo."
    )
    return "\n".join(parts)


def red_round(llm: LLM, catalog: Catalog, store: Store, *, round_no: int,
              workers: int, max_probes: int,
              prior: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Ask Red workers in parallel; return (existing catalog probes, valid new probes)."""
    system = read_prompt("red_prompt.md")
    prior_ids = sorted({f["probe_id"] for f in prior})
    prior_lines: List[str] = []
    for meta in prior[-12:]:
        fid = str(meta.get("finding_id", ""))
        reasons: List[str] = []
        try:
            fpath = store.finding_path(fid)
            if fid and fpath.is_file():
                ev_prior = json.loads(fpath.read_text(encoding="utf-8"))
                reasons = [str(r) for r in (ev_prior.get("oracle_reasons") or [])][:3]
        except (OSError, ValueError):
            reasons = []
        reason_text = " | ".join(reasons)[:400]
        prior_lines.append(
            f"- probe={meta.get('probe_id')} verdict={meta.get('verdict')}"
            + (f" reasons={reason_text}" if reason_text else "")
        )
    prior_summary = "\n".join(prior_lines) or "none"
    catalog_probes = list(catalog.probes.values())
    index_rows = []
    for path in sorted((REPO_ROOT / "modules").glob("*.c")):
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        hooks = []
        for lineno, line in enumerate(lines, 1):
            match = re.search(r'HOOK\(\s*"([^"]+)"', line)
            if match:
                hooks.append(f"{match.group(1)}:{lineno}")
        row = f"{path.relative_to(REPO_ROOT)} ({len(lines)} lines)"
        if hooks:
            row += " hooks: " + ", ".join(hooks)
        index_rows.append(row)
    source_index = "\n".join(index_rows)
    base_ctx = textwrap.dedent(f"""
        Round: {round_no}
        Kernel cell: {os.environ.get('AGENTIC_KERNEL_LABEL', 'unknown')}
        Prior confirmed/false-positive probes: {', '.join(prior_ids) or 'none'}
        Prior finding outcomes (avoid repeating false-positive strategies):
        {prior_summary}
        Open issue probe priorities (from gh issue list): {', '.join(load_open_issue_probes(catalog)) or 'none'}
        Catalog ids: {', '.join(sorted(catalog.probes))}
        Kernel source references (target kernel; use for symbol/hook grounding):
        {kernel_refs_digest(40000)}
        Source index (exact module paths, line counts, HOOK registrations with line numbers):
        {source_index}
        Existing catalog/proposed probes:
    """)
    # With the account limited to 2 concurrent requests, 6 probes per worker
    # would overflow the 8192-token response cap and truncate JSON.
    per_worker = max(1, min(3, max_probes // max(1, workers)))
    user = _worker_prompt(base_ctx, catalog_probes, per_worker)
    log(f"red round {round_no}: starting {workers} worker(s), prompt chars={len(user)}")
    red_started = time.monotonic()
    responses: List[Tuple[int, str]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {
            pool.submit(llm.chat, system, user, json_mode=True): idx
            for idx in range(max(1, workers))
        }
        for fut in concurrent.futures.as_completed(futures):
            idx = futures[fut]
            try:
                responses.append((idx, fut.result()))
            except RuntimeError as exc:
                log(f"red worker {idx}: {exc}")
    responses.sort(key=lambda item: item[0])
    log(f"red round {round_no}: {len(responses)} response(s) in "
        f"{time.monotonic() - red_started:.1f}s")

    proposals: List[Dict[str, Any]] = []
    wanted_existing: List[str] = []
    for idx, raw in responses:
        try:
            data = extract_json(raw)
        except ValueError:
            log(f"red worker {idx}: no JSON, skipping")
            continue
        if not isinstance(data, dict):
            continue
        for pid in data.get("existing_probes", []) or []:
            sid = str(pid)
            if sid in catalog.probes and sid not in wanted_existing:
                wanted_existing.append(sid)
        for probe in data.get("probes", []) or []:
            if not isinstance(probe, dict) or not probe.get("id") or not probe.get("script"):
                continue
            pid = re.sub(r"[^a-z0-9_]", "_", str(probe["id"]).lower())[:64]
            if not pid or pid in catalog.probes or any(p["id"] == pid for p in proposals):
                continue
            probe["id"] = pid
            probe.setdefault("surface", "other")
            probe.setdefault("syscall", "")
            probe.setdefault("oracle_mode", "assert")
            probe.setdefault("severity", "medium")
            probe.setdefault("probe_timeout", 45)
            probe["script"] = str(probe["script"])
            errs = validate_probe_meta(probe, probe["script"], REPO_ROOT)
            if errs:
                log(f"red worker {idx}: probe {pid} rejected: {'; '.join(errs)}")
                continue
            proposals.append(probe)
            if len(proposals) >= max_probes:
                break
        if len(proposals) >= max_probes:
            break

    # Existing probes: respect explicit requests, then unseen catalog probes.
    selected: List[Dict[str, Any]] = []
    for pid in wanted_existing:
        if len(selected) + len(proposals) >= max_probes:
            break
        selected.append(dict(catalog.get(pid) or {}))
    remaining = max_probes - len(selected) - len(proposals)
    if remaining > 0:
        skip = set(prior_ids) | {p["id"] for p in selected} | {p["id"] for p in proposals}
        selected.extend(catalog.select(remaining, skip=skip))
    # Total cap (existing requested first, then fresh proposals).
    selected = [p for p in selected if p.get("id")][:max_probes]
    proposals = proposals[:max(0, max_probes - len(selected))]

    # Red proposals are ephemeral: artifacts only, never committed to repo.
    for probe in proposals:
        path = store.root / "probe-results" / f"proposed-{probe['id']}.sh"
        path.write_text(probe["script"], encoding="utf-8")
        path.chmod(0o755)
        probe["script_path"] = str(path)
    return selected, proposals


# ----------------------------------------------------------------------------- blue
def _allowed_patch(path: str) -> bool:
    norm = str(path).replace("\\", "/")
    if norm.startswith("/") or ".." in norm.split("/"):
        return False
    if any(norm == f or norm.startswith(f) for f in BLUE_FORBIDDEN):
        return False
    return bool(ALLOWED_EDIT_RE.fullmatch(norm))


def apply_patches(ops: List[Dict[str, str]], *, dry: bool = False) -> List[Tuple[Path, str, str]]:
    applied: List[Tuple[Path, str, str]] = []
    try:
        for op in ops:
            rel = str(op.get("path") or op.get("file") or "").replace("\\", "/")
            find = op.get("find", "")
            replace = op.get("replace", "")
            if not rel or not find or find == replace:
                raise ValueError(f"invalid patch op: {op}")
            if not _allowed_patch(rel):
                raise ValueError(f"patch targets forbidden path: {rel}")
            path = REPO_ROOT / rel
            old = path.read_text(encoding="utf-8")
            count = old.count(find)
            if count != 1:
                raise ValueError(f"patch find text must occur exactly once in {rel} (found {count})")
            new = old.replace(find, replace, 1)
            if not dry:
                path.write_text(new, encoding="utf-8")
            applied.append((path, old, new))
    except Exception:
        if not dry:
            revert_patches(applied)
        raise
    return applied


def revert_patches(applied: List[Tuple[Path, str, str]]) -> None:
    for path, old, _new in reversed(applied):
        path.write_text(old, encoding="utf-8")


def _regression_name_reserved(name: str) -> bool:
    return name.startswith("run") or name in ("helper", "helpers", "common")


def _normalize_blue(data: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(data, dict):
        raise ValueError("blue response is not a JSON object")
    raw_edits = data.get("edits")
    if raw_edits is None:
        raw_edits = data.get("patches") or []
    if not isinstance(raw_edits, list):
        raise ValueError("blue edits must be a list")
    if not raw_edits:
        log(f"blue blocked: {str(data.get('risk_notes') or data.get('summary') or 'insufficient evidence')[:300]}")
        return None
    edits: List[Dict[str, str]] = []
    for item in raw_edits:
        if not isinstance(item, dict):
            raise ValueError("blue edit is not an object")
        rel = str(item.get("path") or item.get("file") or "")
        find = item.get("find")
        replace = item.get("replace")
        if not rel or not isinstance(find, str) or not isinstance(replace, str):
            raise ValueError("blue edit needs path, find, replace")
        if not _allowed_patch(rel):
            raise ValueError(f"blue edit targets forbidden path: {rel}")
        if not find or find == replace:
            raise ValueError(f"blue edit has empty find or no-op replacement in {rel}")
        edits.append({"path": rel, "file": rel, "find": find, "replace": replace})
    reg = data.get("regression_test")
    if reg is None:
        reg = data.get("regression")
    if not isinstance(reg, dict):
        raise ValueError("blue response missing regression_test")
    name = re.sub(r"[^a-z0-9_]", "_", str(reg.get("name", "")).lower())[:63]
    if not re.fullmatch(r"[a-z0-9][a-z0-9_]{1,62}", name):
        raise ValueError("invalid regression test name")
    if _regression_name_reserved(name):
        raise ValueError("reserved regression test name")
    content = reg.get("content")
    if content is None:
        content = reg.get("script")
    if not isinstance(content, str):
        raise ValueError("regression test missing content")
    script_errors = validate_probe_script(content)
    if script_errors:
        raise ValueError("regression script invalid: " + "; ".join(script_errors))
    return {
        "summary": str(data.get("summary", "")),
        "edits": edits,
        "regression_test": {"name": name, "content": content},
        "root_cause_hypothesis": str(data.get("root_cause_hypothesis", "")),
        "risk_notes": str(data.get("risk_notes", "")),
    }


def blue_patch(llm: LLM, finding: Dict[str, Any], *, retries: int,
               prior_attempts: Optional[List[Dict[str, Any]]] = None) -> Optional[Dict[str, Any]]:
    system = read_prompt("blue_prompt.md")
    source_context = blue_source_context(finding)
    log(f"blue source context: finding={finding.get('finding_id', '?')} "
        f"chars={len(source_context)}")
    user = textwrap.dedent(f"""
        Confirmed finding JSON:
        {json.dumps(finding, indent=2)[:14000]}

        Target-kernel source references (ground symbol/hook claims):
        {kernel_refs_digest(25000)}

        Current source excerpt (full files, suspected file first, headers, related modules):
        {source_context}

        Return ONLY the JSON schema from your instructions:
        {{"summary":"...", "edits":[{{"path":"modules/foo.c","find":"exact old text","replace":"new text"}}],
          "regression_test":{{"name":"short_snake","content":"#!/bin/bash\\n..."}},
          "root_cause_hypothesis":"...", "risk_notes":"..."}}
        Allowed edit paths: modules/*.c and include/*.h only.
        The regression test must fail on the unpatched armed module and pass after the patch.
        If evidence is insufficient, return edits:[] and regression_test:null.
    """)
    if prior_attempts:
        chunks: List[str] = []
        for idx, prev in enumerate(prior_attempts[-3:], 1):
            status = str(prev.get("status", "rejected"))
            details = "\n".join(str(d) for d in (prev.get("details") or []))
            chunks.append(f"Attempt {idx} ({status}):\n{details[-3500:]}")
        user += (
            "\n\nPrevious rejected Blue attempts for THIS finding. The fixes below "
            "failed VM validation; use the reported failures to avoid repeating the "
            "same mistake (and return edits:[] if this is documented/allowed behavior):\n"
            + "\n\n".join(chunks)
        )
    last = ""
    prompt = user
    for attempt in range(1, max(1, retries) + 1):
        try:
            data = extract_json(llm.chat(system, prompt, json_mode=True))
            normalized = _normalize_blue(data)
            if normalized is not None:
                # Catch literal find/replace mismatches inside the retry loop
                # while the model still has the validation error in context.
                apply_patches(normalized["edits"], dry=True)
                return normalized
            # Valid blocked response: retrying would just repeat the block.
            log(f"blue attempt {attempt} rejected: blue declined to patch")
            return None
        except (ValueError, RuntimeError) as exc:
            last = str(exc)
            log(f"blue attempt {attempt} rejected: {last}")
            prompt = (
                user
                + "\n\nYour previous response failed validation: "
                + last[:1000]
                + "\nReturn a corrected complete JSON object matching the schema."
            )
    return None


def write_regression(name: str, script: str) -> Path:
    if not re.fullmatch(r"[a-z0-9][a-z0-9_]{1,62}", name):
        raise ValueError(f"unsafe regression test name: {name!r}")
    if _regression_name_reserved(name):
        raise ValueError(f"reserved regression test name: {name!r}")
    errors = validate_probe_script(script)
    if errors:
        raise ValueError("regression script invalid: " + "; ".join(errors))
    path = REPO_ROOT / "test" / "regression" / f"{name}.sh"
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raise ValueError(f"regression {path} already exists")
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)
    return path


def load_heldout_probes(dir_arg: str) -> List[Dict[str, Any]]:
    """Load hidden probes from an external directory, never into repo files.

    Supports either a catalog.json compatible with ci/probes/catalog.json or a
    flat directory of executable *.sh probes. Invalid entries fail closed.
    """
    if not dir_arg:
        return []
    root = Path(dir_arg).expanduser().resolve()
    if not root.is_dir():
        raise SystemExit(f"held-out probe directory does not exist: {root}")
    entries: List[Dict[str, Any]] = []
    cat_path = root / "catalog.json"
    if cat_path.is_file():
        try:
            raw = json.loads(cat_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise SystemExit(f"cannot parse held-out catalog {cat_path}: {exc}")
        raw_list = raw.get("probes", []) if isinstance(raw, dict) else raw
        if not isinstance(raw_list, list):
            raise SystemExit(f"invalid held-out catalog format: {cat_path}")
        for item in raw_list:
            if isinstance(item, dict):
                entries.append(dict(item))
    else:
        for script_path in sorted(root.glob("*.sh")):
            pid = re.sub(r"[^a-z0-9_]", "_", script_path.stem.lower())[:64]
            entries.append({
                "id": pid,
                "surface": "heldout",
                "description": f"held-out probe {pid}",
                "oracle_mode": "assert",
                "severity": "high",
                "probe_timeout": 45,
                "script": script_path.name,
            })
    probes: List[Dict[str, Any]] = []
    seen = set()
    for item in entries:
        pid = re.sub(r"[^a-z0-9_]", "_", str(item.get("id", "")).lower())[:64]
        if not pid or pid in seen:
            continue
        raw_script = item.get("script")
        if not isinstance(raw_script, str) or not raw_script.strip():
            raise SystemExit(f"held-out probe {pid}: missing script")
        probe = dict(item)
        probe["id"] = pid
        probe.setdefault("surface", "heldout")
        probe.setdefault("description", f"held-out probe {pid}")
        probe.setdefault("oracle_mode", "assert")
        probe.setdefault("severity", "high")
        probe.setdefault("probe_timeout", 45)
        if "\n" in raw_script or raw_script.startswith("#!"):
            script_text = raw_script
            probe.pop("script_path", None)
            probe["script"] = script_text
        else:
            rel = Path(raw_script)
            if rel.is_absolute():
                raise SystemExit(f"held-out probe {pid}: script must be relative to {root}")
            sp = (root / rel).resolve()
            try:
                sp.relative_to(root)
            except ValueError:
                raise SystemExit(f"held-out probe {pid}: script escapes {root}")
            if not sp.is_file():
                raise SystemExit(f"held-out probe {pid}: missing script {sp}")
            script_text = sp.read_text(encoding="utf-8")
            probe["script_path"] = str(sp)
            probe.pop("script", None)
        errs = validate_probe_meta(probe, script_text, REPO_ROOT)
        if errs:
            raise SystemExit(f"invalid held-out probe {pid}: {'; '.join(errs)}")
        seen.add(pid)
        probes.append(probe)
    if not probes:
        raise SystemExit(f"held-out probe directory contains no valid probes: {root}")
    return probes


def run_blue(
    *, llm: LLM, finding: Dict[str, Any], bridge: VMBridge, store: Store,
    suite: str, retries: int, verify_fail_before: bool, no_pr: bool,
    pr_ctx: Optional[Dict[str, Any]] = None,
    heldout_probes: Optional[List[Dict[str, Any]]] = None,
    round_no: int = 0,
    prior_attempts: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Apply a Blue patch with fail-before proof and armed battery validation."""
    result = {"finding_id": finding["finding_id"], "status": "rejected", "details": []}
    proposal = blue_patch(llm, finding, retries=retries, prior_attempts=prior_attempts)
    if not proposal:
        result["details"].append("blue agent produced no valid patch")
        return result

    reg = proposal["regression_test"]
    applied: List[Tuple[Path, str, str]] = []
    created_reg: Optional[Path] = None
    heldout_base: Dict[str, Dict[str, Any]] = {}
    heldout_store: Optional[Store] = None
    heldout_runner: Optional[ProbeRunner] = None
    committed = False
    try:
        if heldout_probes:
            try:
                heldout_store = Store(store.root / "heldout")
                heldout_runner = ProbeRunner(
                    bridge, heldout_store, REPO_ROOT,
                    heldout_store.state.setdefault("probe_cache", {}),
                    timeout_default=45,
                )
                heldout_base = {
                    p["id"]: v for p, v in heldout_runner.run_batch(
                        heldout_probes, round_no=round_no, clean_runs=1,
                    )
                }
                (store.root / "heldout" / "baseline.json").write_text(
                    json.dumps({
                        pid: {"verdict": v.get("verdict"), "oracle_reasons": v.get("oracle_reasons", [])}
                        for pid, v in heldout_base.items()
                    }, indent=2, sort_keys=True) + "\n"
                )
            except VMBridgeError as exc:
                result["details"].append(f"held-out baseline failed: {str(exc)[:2000]}")
                return result
        applied = apply_patches(proposal["edits"])
        created_reg = write_regression(reg["name"], reg["content"])
        # Revert source for fail-before proof: regression must fail on old module.
        if verify_fail_before:
            revert_patches(applied)
            source_hash = bridge.compute_source_hash()
            reg_text = created_reg.read_text(encoding="utf-8")
            ok_fail, res_fail = bridge.run_regression_script(
                name=reg["name"], script=reg_text, source_hash=source_hash, expect="fail",
            )
            result["fail_before_exit_code"] = res_fail.get("exit_code")
            if not ok_fail:
                result["details"].append(
                    f"regression did not fail before patch (rc={res_fail['exit_code']})\n"
                    f"stdout={str(res_fail.get('output') or '')[-1500:]}\n"
                    f"stderr={str(res_fail.get('stderr') or '')[-1000:]}"
                )
                return result
        # Re-apply and let run_regression_script boot/build the patched armed snapshot.
        for path, old, new in applied:
            path.write_text(new, encoding="utf-8")
        source_hash = bridge.compute_source_hash()
        reg_text = created_reg.read_text(encoding="utf-8")
        ok_pass, res_pass = bridge.run_regression_script(
            name=reg["name"], script=reg_text, source_hash=source_hash, expect="pass",
        )
        result["post_patch_exit_code"] = res_pass.get("exit_code")
        if not ok_pass:
            result["details"].append(
                f"patched regression still fails (rc={res_pass['exit_code']})\n"
                f"stdout={str(res_pass.get('output') or '')[-1500:]}\n"
                f"stderr={str(res_pass.get('stderr') or '')[-1000:]}"
            )
            return result
        # Battery plus full regression phase on the patched armed snapshot.
        tag = f"agentic-armed-{source_hash[:12]}"
        if bridge.current_snapshot != tag:
            bridge.ensure_mode("armed", source_hash=source_hash)
        bridge._guest_run("battery", label=f"{finding['finding_id']}-battery", timeout=3600)
        bridge._guest_run("regression", label=f"{finding['finding_id']}-regression", timeout=1800)
        if heldout_probes and heldout_runner is not None and heldout_store is not None:
            try:
                post = {
                    p["id"]: v for p, v in heldout_runner.run_batch(
                        heldout_probes, round_no=round_no, clean_runs=1,
                    )
                }
            except VMBridgeError as exc:
                result["details"].append(f"held-out post-patch run failed: {str(exc)[:2000]}")
                return result
            (store.root / "heldout" / "post.json").write_text(
                json.dumps({
                    pid: {"verdict": v.get("verdict"), "oracle_reasons": v.get("oracle_reasons", [])}
                    for pid, v in post.items()
                }, indent=2, sort_keys=True) + "\n"
            )
            rank = {"pass": 0, "probable": 1, "confirmed_leak": 2}
            regressions: List[str] = []
            for pid, pv in post.items():
                bver = str(heldout_base.get(pid, {}).get("verdict", ""))
                pver = str(pv.get("verdict", ""))
                if pver == "false_positive":
                    if bver != "false_positive":
                        regressions.append(f"{pid}: {bver or 'none'} -> false_positive")
                elif pver in rank:
                    if bver not in rank or rank[pver] > rank[bver]:
                        regressions.append(f"{pid}: {bver or 'none'} -> {pver}")
            result["heldout"] = {
                pid: {"baseline": heldout_base.get(pid, {}).get("verdict"),
                      "post": pv.get("verdict")}
                for pid, pv in post.items()
            }
            if regressions:
                result["details"].append(
                    "held-out probe regression: " + "; ".join(regressions)[:2000]
                )
                return result
        result["status"] = "validated"
        result["source_hash"] = source_hash
        result["summary"] = proposal.get("summary", "")
        result["root_cause_hypothesis"] = proposal.get("root_cause_hypothesis", "")
        result["risk_notes"] = proposal.get("risk_notes", "")
        result["files"] = [str(p.relative_to(REPO_ROOT)) for p, _o, _n in applied] + [
            str(created_reg.relative_to(REPO_ROOT))
        ]
        result["regression"] = reg["name"]
        if not no_pr:
            cinfo = commit_and_pr(finding, result, pr_ctx=pr_ctx)
            result["commit"] = cinfo
            if cinfo.get("commit_sha"):
                committed = True
            if cinfo.get("error"):
                result["status"] = "rejected"
                result["details"].append(f"commit/PR failed: {cinfo['error']}")
                return result
        (store.root / "patches" / f"{finding['finding_id']}.json").write_text(
            json.dumps({"proposal": proposal, "applied_at": utc_now()}, indent=2) + "\n"
        )
        return result
    except (ValueError, VMBridgeError, subprocess.SubprocessError, OSError) as exc:
        result["details"].append(f"error: {str(exc)[:8000]}")
        return result
    finally:
        if result["status"] != "validated" and not committed:
            if applied:
                revert_patches(applied)
            if created_reg and created_reg.exists():
                created_reg.unlink()


def commit_and_pr(finding: Dict[str, Any], result: Dict[str, Any],
                  pr_ctx: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Commit verified patch on an agentic branch and maintain one draft PR."""
    files = result.get("files", [])
    info: Dict[str, Any] = {"files": files}
    if pr_ctx is None:
        pr_ctx = {}
    try:
        subprocess.run(["git", "rev-parse", "--is-inside-work-tree"], cwd=REPO_ROOT,
                       check=True, capture_output=True)
    except subprocess.CalledProcessError:
        return {**info, "error": "not a git worktree"}
    dirty = subprocess.run(["git", "status", "--porcelain", "--", *files], cwd=REPO_ROOT,
                           capture_output=True, text=True)
    if not dirty.stdout.strip():
        return {**info, "error": "no changes to commit"}

    branch = pr_ctx.get("branch")
    if not branch:
        base = "agentic/auto-" + time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        branch = base
        suffix = 2
        while subprocess.run(["git", "show-ref", "--verify", "--quiet", f"refs/heads/{branch}"],
                             cwd=REPO_ROOT).returncode == 0:
            branch = f"{base}-{suffix}"
            suffix += 1
        proc = subprocess.run(["git", "checkout", "-b", branch], cwd=REPO_ROOT,
                              capture_output=True, text=True)
        if proc.returncode != 0:
            return {**info, "error": f"git checkout -b {branch}: {proc.stderr.strip()[-800:]}"}
        pr_ctx["branch"] = branch
        pr_ctx["pr_url"] = None
        pr_ctx["findings"] = []
    else:
        cur = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=REPO_ROOT,
                             capture_output=True, text=True).stdout.strip()
        if cur != branch:
            proc = subprocess.run(["git", "checkout", branch], cwd=REPO_ROOT,
                                  capture_output=True, text=True)
            if proc.returncode != 0:
                return {**info, "branch": branch,
                        "error": f"git checkout {branch}: {proc.stderr.strip()[-800:]}"}
    info["branch"] = branch
    env = os.environ.copy()
    env.setdefault("GIT_AUTHOR_NAME", "Singularity Agentic Bot")
    env.setdefault("GIT_AUTHOR_EMAIL", "agentic-bot@localhost")
    env.setdefault("GIT_COMMITTER_NAME", "Singularity Agentic Bot")
    env.setdefault("GIT_COMMITTER_EMAIL", "agentic-bot@localhost")
    proc = subprocess.run(["git", "add", "--", *files], cwd=REPO_ROOT,
                          capture_output=True, text=True)
    if proc.returncode != 0:
        return {**info, "error": f"git add failed: {proc.stderr.strip()[-800:]}"}
    proc = subprocess.run(
        ["git", "commit", "-m",
         f"agentic: fix {finding['probe_id']} ({finding['finding_id']})",
         "-m", f"Oracle verdict: {finding['verdict']} severity={finding['severity']} "
               f"kernel={finding['kernel']}\nRegression: test/regression/{result['regression']}.sh",
         "--", *files],
        cwd=REPO_ROOT, capture_output=True, text=True, env=env,
    )
    if proc.returncode != 0:
        return {**info, "error": f"git commit failed: {proc.stderr.strip()[-800:]}"}
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT,
                         capture_output=True, text=True).stdout.strip()
    info["commit_sha"] = sha
    pr_ctx.setdefault("findings", []).append(finding["finding_id"])

    remote = subprocess.run(["git", "remote", "get-url", "origin"], cwd=REPO_ROOT,
                            capture_output=True, text=True)
    if remote.returncode == 0 and remote.stdout.strip():
        proc = subprocess.run(["git", "push", "-u", "origin", branch], cwd=REPO_ROOT,
                              capture_output=True, text=True, env=env, timeout=180)
        if proc.returncode != 0:
            return {**info, "error": f"git push failed: {proc.stderr.strip()[-800:]}"}
        info["pushed"] = True
    else:
        info["note"] = "no origin remote; branch and commit are local only"

    if info.get("pushed") and shutil.which("gh") and not pr_ctx.get("pr_url"):
        pr_body = textwrap.dedent(f"""
            Automated Blue patch(es) for confirmed stealth finding(s).

            Finding: `{finding['finding_id']}` (probe `{finding['probe_id']}`, kernel {finding['kernel']}, cell {finding['cell']})
            Verdict: {finding['verdict']}; severity: {finding['severity']}
            Regression: `test/regression/{result['regression']}.sh`
            Source hash: `{result.get('source_hash', '')[:16]}`

            Evidence: `artifacts/agentic/findings/{finding['finding_id']}.json`.
            Validated in-VM: fail-before regression, post-patch regression, armed
            battery, and held-out probes must all pass. The agentic-loop autoland
            merges this PR automatically once its checks pass; if branch protection
            or a review is desired, enable it on the default branch. Review this
            diff for regressions the held-out probes do not cover.
        """)
        cmd = [
            "gh", "pr", "create", "--draft", "--head", branch,
            "--title", f"agentic: automated stealth fixes ({finding['probe_id']})",
            "--body", pr_body,
        ]
        proc = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True, env=env)
        info["gh_rc"] = proc.returncode
        info["gh_stdout"] = proc.stdout.strip()
        info["gh_stderr"] = proc.stderr.strip()[-800:]
        url = proc.stdout.strip().splitlines()[-1].strip() if proc.stdout.strip() else ""
        if proc.returncode == 0 and url.startswith("http"):
            pr_ctx["pr_url"] = url
        elif proc.returncode != 0 and "already exists" in proc.stderr.lower():
            q = subprocess.run(
                ["gh", "pr", "list", "--head", branch, "--json", "url", "--jq", ".[0].url"],
                cwd=REPO_ROOT, capture_output=True, text=True, env=env,
            )
            found = q.stdout.strip()
            if q.returncode == 0 and found.startswith("http"):
                pr_ctx["pr_url"] = found
        if pr_ctx.get("pr_url"):
            info["pr_url"] = pr_ctx["pr_url"]
            edit = subprocess.run(
                ["gh", "pr", "edit", pr_ctx["pr_url"], "--add-label", "ci/armed-hosted"],
                cwd=REPO_ROOT, capture_output=True, text=True, env=env,
            )
            info["label_rc"] = edit.returncode
            if edit.returncode != 0:
                info["label_stderr"] = edit.stderr.strip()[-500:]
    elif pr_ctx.get("pr_url"):
        info["pr_url"] = pr_ctx["pr_url"]
    elif info.get("pushed"):
        info.setdefault("note", "gh not installed; branch pushed without PR")
    return info


# ----------------------------------------------------------------------------- research
def _load_research() -> Dict[str, Any]:
    path = REPO_ROOT / "research" / "techniques.yaml"
    data: Any = {}
    if path.exists():
        text = path.read_text(encoding="utf-8")
        try:
            import yaml  # type: ignore
            data = yaml.safe_load(text) or {}
        except ImportError:
            try:
                data = json.loads(text)
            except ValueError:
                data = {}
    if not isinstance(data, dict):
        data = {}
    if not isinstance(data.get("techniques"), list):
        data["techniques"] = []
    if not isinstance(data.get("backlog"), list):
        data["backlog"] = []
    return data


def _save_research(path: Path, data: Dict[str, Any]) -> None:
    try:
        import yaml  # type: ignore
        text = "# Research techniques and backlog (updated by Research Agent)\n"
        text += yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    except ImportError:
        text = json.dumps(data, indent=2) + "\n"
    path.write_text(text, encoding="utf-8")


def _load_proposed_catalog(out_dir: Path) -> Dict[str, Dict[str, Any]]:
    cat_path = out_dir / "proposed_catalog.json"
    out: Dict[str, Dict[str, Any]] = {}
    if cat_path.exists():
        try:
            raw = json.loads(cat_path.read_text(encoding="utf-8"))
            for item in raw.get("probes", []) if isinstance(raw, dict) else []:
                if isinstance(item, dict) and item.get("id") and item.get("script"):
                    out[str(item["id"])] = item
        except (OSError, ValueError):
            pass
    return out


def run_research(llm: LLM, store: Store, *, max_proposals: int = 3) -> Dict[str, Any]:
    system = read_prompt("research_prompt.md") + (
        "\n\nCRITICAL OUTPUT FORMAT: Return a single valid JSON object only, "
        "starting with '{' and ending with '}'. Do not output markdown, headings, "
        "bullet lists, tables, or prose outside the JSON object."
    )
    catalog = read_json(HERE.parent / "probes" / "catalog.json")
    research = _load_research()
    prior_findings = store.state.get("findings", [])[:20]
    open_issues: List[Dict[str, Any]] = []
    try:
        proc = subprocess.run(
            ["gh", "issue", "list", "--state", "open", "--json", "number,title,body",
             "--jq", '.[] | select(.title | startswith("agentic:"))'],
            capture_output=True, text=True, timeout=30,
            env={**os.environ, "GH_TOKEN": os.environ.get("GH_TOKEN", "")},
        )
        if proc.returncode == 0 and proc.stdout.strip():
            open_issues = json.loads(proc.stdout)
    except Exception:
        open_issues = []
    user = textwrap.dedent(f"""
        Current probe catalog:
        {json.dumps(catalog, indent=2)[:16000]}

        Current research techniques/backlog:
        {json.dumps(research, indent=2)[:16000]}

        Prior findings (probe ids/verdicts):
        {json.dumps(prior_findings, indent=2)[:6000]}

        Open tracker issues from previous runs (prioritize covering these leaks):
        {json.dumps(open_issues, indent=2)[:6000]}

        Attack surface notes:
        {(REPO_ROOT / 'research' / 'attack_surface.md').read_text(encoding='utf-8')[-12000:]}

        Kernel source references (target kernel; use for symbol/hook grounding):
        {kernel_refs_digest(50000)}

        Kernel matrix: 3.10, 4.4, 5.4, 5.10, 5.15, 6.1, 6.8, 6.12.

        Hook sources:
        {source_digest(max_bytes=120000)}

        Return ONLY the JSON schema from your instructions with at most {max_proposals}
        probe_specs. Keep the response compact: at most 3 techniques, at most 2 backlog
        items, attack_surface_markdown <= 1500 chars, and each probe script <= 4096 chars.
        Each probe_spec must be deterministic, safe, and pass the probe contract.
    """)
    compact_user = textwrap.dedent("""
        Return ONLY one raw JSON object (no markdown, no fences, no prose) with this
        compact shape:
        {"techniques":[{"id":"lower_snake_id","name":"short name","surface":"surface",
        "description":"<=300 chars","priority":"high"}],
        "probe_specs":[{"id":"research_<surface>_<slug>","surface":"surface",
        "description":"<=300 chars","script":"#!/bin/bash\\n...","oracle_mode":"assert",
        "severity":"high","probe_timeout":45}],
        "attack_surface_markdown":"<=1000 chars","backlog":[]}
        Limits: at most 1 technique, at most 1 probe_spec, script <= 3000 chars, total
        output <= 8000 chars. Focus on one high-value uncovered surface from: tracing,
        BPF/BTF, kprobe debugfs, audit, timing, compat/ia32, filesystem metadata,
        process lineage, network, persistence/integrity, logs.
        Your previous response was truncated or not valid JSON; obey these size limits.
    """)
    data: Any = None
    last_exc: Optional[Exception] = None
    prompt = user
    for attempt in range(1, 4):
        raw = llm.chat(
            system, prompt,
            max_tokens=8192 if attempt == 1 else 4096,
            json_mode=True,
        )
        try:
            parsed = extract_json(raw)
            finish = getattr(llm, "last_finish_reason", "")
            if finish == "length":
                raise ValueError("research response truncated (finish_reason=length)")
            data = parsed
            break
        except ValueError as exc:
            last_exc = exc
            finish = getattr(llm, "last_finish_reason", "")
            preview = raw[:400].replace("\n", "\\n")
            log(
                f"research JSON parse error (attempt {attempt}): {exc}; "
                f"chars={len(raw)} finish_reason={finish} "
                f"reasoning_chars={llm.last_reasoning_chars} usage={llm.last_usage} "
                f"preview={preview!r}"
            )
            if finish == "length":
                log("research output hit token limit; retrying with compact schema")
            if attempt == 1:
                prompt = compact_user
            else:
                prompt = compact_user + (
                    "\nPrevious retry still failed. Output ONLY the minimal JSON object; "
                    "drop optional fields and shorten the probe script."
                )
    if data is None:
        raise ValueError(f"research response is not JSON: {last_exc}")
    if not isinstance(data, dict):
        raise ValueError("research response must be a JSON object")
    now = utc_now()
    added_techniques: List[str] = []
    tech_by_id = {
        str(t.get("id")): t for t in research.get("techniques", [])
        if isinstance(t, dict) and t.get("id")
    }
    for t in data.get("techniques", []) or []:
        if not isinstance(t, dict):
            continue
        tid = re.sub(r"[^a-z0-9_]", "_", str(t.get("id", "")).lower())[:64]
        if not tid or tid in tech_by_id:
            continue
        name = str(t.get("name", "")).strip()
        desc = str(t.get("description", "")).strip()
        if not name or not desc:
            continue
        entry = {
            "id": tid,
            "name": name[:200],
            "surface": str(t.get("surface", "other"))[:100],
            "description": desc[:2000],
            "priority": str(t.get("priority", "medium")).lower()
                if str(t.get("priority", "medium")).lower() in ("low", "medium", "high", "critical")
                else "medium",
            "references": [str(x)[:300] for x in (t.get("references") or [])][:8]
                if isinstance(t.get("references"), list) else [],
            "probe_id": str(t.get("probe_id", ""))[:64],
        }
        research["techniques"].append(entry)
        tech_by_id[tid] = entry
        added_techniques.append(tid)

    out_dir = HERE / "probes" / "proposed"
    out_dir.mkdir(parents=True, exist_ok=True)
    proposed = _load_proposed_catalog(out_dir)
    base_ids = {str(p.get("id")) for p in catalog.get("probes", []) if isinstance(p, dict)}
    written: List[str] = []
    for spec in (data.get("probe_specs") or [])[:max_proposals]:
        if not isinstance(spec, dict) or not spec.get("id") or not spec.get("script"):
            continue
        pid = re.sub(r"[^a-z0-9_]", "_", str(spec["id"]).lower())[:64]
        if not pid or pid in base_ids or pid in proposed:
            continue
        spec = dict(spec)
        spec["id"] = pid
        spec.setdefault("surface", "other")
        spec.setdefault("syscall", "")
        spec.setdefault("oracle_mode", "assert")
        spec.setdefault("severity", "medium")
        spec.setdefault("probe_timeout", 45)
        script = str(spec["script"])
        errs = validate_probe_meta(spec, script, REPO_ROOT)
        if errs:
            log(f"research probe {pid} rejected: {'; '.join(errs)}")
            continue
        script_path = out_dir / f"{pid}.sh"
        script_path.write_text(script, encoding="utf-8")
        script_path.chmod(0o755)
        meta_keys = (
            "id", "surface", "syscall", "description", "oracle_mode", "severity",
            "probe_timeout", "requires_tools", "suspected_file", "suspected_line",
            "root_cause_hypothesis",
        )
        meta = {k: spec[k] for k in meta_keys if k in spec}
        meta["script"] = f"{pid}.sh"
        proposed[pid] = meta
        (out_dir / f"{pid}.json").write_text(json.dumps(meta, indent=2) + "\n")
        written.append(pid)
    if written:
        (out_dir / "proposed_catalog.json").write_text(json.dumps(
            {"version": 1, "probes": [proposed[k] for k in sorted(proposed)]},
            indent=2, sort_keys=False,
        ) + "\n")

    md = str(data.get("attack_surface_markdown") or data.get("notes") or "").strip()
    if md:
        with (REPO_ROOT / "research" / "attack_surface.md").open("a", encoding="utf-8") as fh:
            fh.write(f"\n\n## Research notes — {now}\n\n{md[:20000]}\n")

    added_backlog: List[str] = []
    backlog_by_id = {
        str(b.get("id")): b for b in research.get("backlog", [])
        if isinstance(b, dict) and b.get("id")
    }
    for b in data.get("backlog", []) or []:
        if not isinstance(b, dict):
            continue
        bid = re.sub(r"[^a-z0-9_]", "_", str(b.get("id", "")).lower())[:64]
        note = str(b.get("note", "")).strip()
        if not bid or bid in backlog_by_id or not note:
            continue
        prio = str(b.get("priority", "medium")).lower()
        entry = {
            "id": bid,
            "priority": prio if prio in ("low", "medium", "high", "critical") else "medium",
            "note": note[:2000],
        }
        research["backlog"].append(entry)
        backlog_by_id[bid] = entry
        added_backlog.append(bid)
    if added_techniques or added_backlog or written:
        _save_research(REPO_ROOT / "research" / "techniques.yaml", research)

    record = {
        "at": now,
        "written_probes": written,
        "techniques_added": added_techniques,
        "backlog_added": added_backlog,
        "attack_surface_markdown_chars": len(md),
    }
    research_dir = store.root / "research"
    research_dir.mkdir(parents=True, exist_ok=True)
    (research_dir / f"research-{int(time.time())}.json").write_text(
        json.dumps(record, indent=2) + "\n"
    )
    return record


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


# ----------------------------------------------------------------------------- referee
def referee_finding(llm: LLM, finding: Dict[str, Any], probe: Dict[str, Any],
                    store: Store) -> Dict[str, Any]:
    """Advisory root-cause refinement; never changes Oracle verdict/confidence."""
    system = read_prompt("referee_prompt.md")
    suspected = str(finding.get("suspected_file", ""))
    excerpt = ""
    try:
        path = (REPO_ROOT / suspected).resolve()
        if path.is_file() and str(path).startswith(str(REPO_ROOT.resolve()) + os.sep):
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            line_no = max(1, int(finding.get("suspected_line") or 1))
            lo = max(0, line_no - 40)
            hi = min(len(lines), line_no + 40)
            excerpt = "\n".join(f"{i + 1}: {lines[i]}" for i in range(lo, hi))
    except (OSError, ValueError):
        excerpt = ""
    if not excerpt:
        excerpt = source_digest(max_files=8, max_bytes=60000)
    try:
        probe_script = (
            Path(probe["script_path"]).read_text(encoding="utf-8")
            if probe.get("script_path") else str(probe.get("script", ""))
        )
    except (OSError, KeyError):
        probe_script = ""
    index_lines = []
    for p in sorted((REPO_ROOT / "modules").glob("*.c")):
        try:
            n = len(p.read_text(encoding="utf-8", errors="replace").splitlines())
        except OSError:
            n = 0
        index_lines.append(f"{p.relative_to(REPO_ROOT)}: {n} lines")
    for p in sorted((REPO_ROOT / "include").glob("*.h")):
        try:
            n = len(p.read_text(encoding="utf-8", errors="replace").splitlines())
        except OSError:
            n = 0
        index_lines.append(f"{p.relative_to(REPO_ROOT)}: {n} lines")
    user = textwrap.dedent(f"""
        Finding JSON:
        {json.dumps(finding, indent=2)[:16000]}

        Probe script:
        {probe_script[:8000]}

        Source index:
        {chr(10).join(index_lines)}

        Hook source excerpt ({suspected}):
        {excerpt[:30000]}

        Return ONLY the Referee JSON schema from your instructions.
    """)
    try:
        data = extract_json(llm.chat(system, user, max_tokens=4096, json_mode=True))
    except (ValueError, RuntimeError) as exc:
        log(f"referee failed for {finding.get('finding_id')}: {exc}")
        return finding
    if not isinstance(data, dict):
        return finding
    refined = dict(finding)
    adopted_file = str(refined.get("suspected_file", ""))
    adopted_line = int(refined.get("suspected_line") or 0)
    sf = str(data.get("suspected_file") or "")
    try:
        if sf:
            sp = (REPO_ROOT / sf).resolve()
            sp.relative_to(REPO_ROOT.resolve())
            if sp.is_file():
                lines = sp.read_text(encoding="utf-8", errors="replace").splitlines()
                sl = int(data.get("suspected_line") or 0)
                if 1 <= sl <= max(1, len(lines)):
                    adopted_file = sf
                    adopted_line = sl
    except (OSError, ValueError, TypeError):
        pass
    hyp = str(data.get("root_cause_hypothesis") or "").strip()
    if hyp:
        refined["root_cause_hypothesis"] = hyp[:2000]
    if adopted_file:
        refined["suspected_file"] = adopted_file
        refined["suspected_line"] = max(0, adopted_line)
    sev = str(data.get("severity") or "")
    conf = data.get("confidence")
    try:
        conf_f = max(0.0, min(1.0, float(conf))) if conf is not None else None
    except (TypeError, ValueError):
        conf_f = None
    refined["referee_analysis"] = {
        "at": utc_now(),
        "suspected_file": adopted_file,
        "suspected_line": adopted_line,
        "root_cause_hypothesis": hyp[:2000],
        "severity": sev if sev in ("low", "medium", "high", "critical") else "",
        "confidence": conf_f,
        "notes": str(data.get("notes", ""))[:2000],
    }
    return refined


# ----------------------------------------------------------------------------- main loop
def make_bridge(args: argparse.Namespace) -> VMBridge:
    return VMBridge(
        cell=args.cell,
        kernel=args.kernel,
        repo_root=str(REPO_ROOT),
        base_snapshot=args.base_snapshot,
        timeout_default=args.probe_timeout,
        wait_timeout=args.wait_timeout,
    )


def _csv_env(name: str) -> List[str]:
    return [item.strip() for item in os.environ.get(name, "").split(",") if item.strip()]


def make_llm(args: argparse.Namespace) -> LLM:
    key = os.environ.get("AGENT_LLM_API_KEY", "")
    if not key:
        raise SystemExit("AGENT_LLM_API_KEY is required for model-driven modes")
    fallback_provider_keys = [
        os.environ.get("AGENT_LLM_FALLBACK_API_KEY", ""),
        os.environ.get("AGENT_LLM_FALLBACK_API_KEY_2", ""),
    ]
    return LLM(
        api_key=key,
        fallback_models=_csv_env("AGENT_LLM_FALLBACK_MODELS"),
        base_url=os.environ.get("AGENT_LLM_BASE_URL", "http://127.0.0.1:11434/v1"),
        model=os.environ.get("AGENT_LLM_MODEL", args.model or "gpt-4.1-mini"),
        fallback_provider_base_url=os.environ.get("AGENT_LLM_FALLBACK_BASE_URL", ""),
        fallback_provider_api_keys=fallback_provider_keys,
        fallback_provider_models=_csv_env("AGENT_LLM_FALLBACK_PROVIDER_MODELS"),
    )


def evaluate_gate(findings: List[Dict[str, Any]],
                  patches: List[Dict[str, Any]]) -> Dict[str, Any]:
    """CI gate: any Oracle-detected leak keeps the pipeline red.

    A validated Blue patch is recorded for triage, but it cannot turn the same
    run green: the fix must land and a later detector run must prove the armed
    tree clean. This is what forces the rootkit to be fixed/enhanced after a
    successful AI detection.
    """
    detections = [
        f for f in findings
        if f.get("verdict") in ("confirmed_leak", "probable")
    ]
    validated = {
        p.get("finding_id") for p in patches
        if p.get("status") == "validated" and p.get("finding_id")
    }
    return {
        "fail": bool(detections),
        "detected": len(detections),
        "confirmed": sum(1 for f in detections if f.get("verdict") == "confirmed_leak"),
        "probable": sum(1 for f in detections if f.get("verdict") == "probable"),
        "patched": sum(1 for f in detections if f.get("finding_id") in validated),
        "unpatched": sum(1 for f in detections if f.get("finding_id") not in validated),
        "findings": [
            {
                "finding_id": f.get("finding_id"),
                "probe_id": f.get("probe_id"),
                "verdict": f.get("verdict"),
                "severity": f.get("severity"),
                "patch_commit": f.get("patch_commit"),
            }
            for f in detections
        ],
    }


def select_patches(findings: List[Dict[str, Any]], ledger: List[Dict[str, Any]],
                   max_attempts: int = 2) -> List[Dict[str, Any]]:
    attempts: Dict[str, int] = {}
    for p in ledger:
        fid = p.get("finding_id")
        if not fid:
            continue
        if p.get("status") == "validated":
            attempts[fid] = 10 ** 6
        else:
            attempts[fid] = attempts.get(fid, 0) + 1
    out = [
        f for f in findings
        if f.get("verdict") in ("confirmed_leak", "probable")
        and attempts.get(f["finding_id"], 0) < max_attempts
    ]
    out.sort(key=lambda f: (SEVERITY_ORDER.get(f.get("severity"), 9), -float(f.get("confidence", 0))))
    return out


def load_open_issue_probes(catalog: "Catalog") -> List[str]:
    """Return catalog probe ids named in open agentic:* tracker issues.

    The workflow files these issues for confirmed leaks; prioritizing their
    probe ids makes every later run re-try the known open leaks instead of
    leaving them to an LLM's ad-hoc existing_probes selection.
    """
    try:
        proc = subprocess.run(
            ["gh", "issue", "list", "--state", "open", "--json", "number,title,body"],
            capture_output=True, text=True, timeout=30,
            env={**os.environ, "GH_TOKEN": os.environ.get("GH_TOKEN", "")},
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return []
        issues = json.loads(proc.stdout)
    except Exception:
        return []
    if not isinstance(issues, list):
        return []
    out: List[str] = []
    for issue in issues:
        if not isinstance(issue, dict):
            continue
        if not str(issue.get("title", "")).startswith("agentic:"):
            continue
        body = str(issue.get("body", ""))
        for match in re.finditer(r"\b[a-z0-9][a-z0-9_]{1,63}\b", body):
            pid = match.group(0)
            if pid in catalog.probes and pid not in out:
                out.append(pid)
    return out


def load_patchable_findings(store: Store) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for meta in store.state.get("findings", []):
        fid = meta.get("finding_id")
        if not fid:
            continue
        path = store.finding_path(fid)
        if not path.exists():
            continue
        try:
            ev = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if ev.get("verdict") in ("confirmed_leak", "probable"):
            out.append(ev)
    return out


def loop(args: argparse.Namespace) -> int:
    stop = load_yaml(HERE / "stop_rules.yaml")
    rules = {
        "max_rounds": int(stop.get("max_rounds", 5)),
        "no_new_findings_rounds": int(stop.get("no_new_findings_rounds", 2)),
        "max_probes_per_round": int(stop.get("max_probes_per_round", 12)),
        "max_probes_total": int(stop.get("max_probes_total", 100)),
        "red_workers": int(stop.get("red_workers", 4)),
        "wall_clock_minutes": int(stop.get("wall_clock_minutes", 180)),
        "blue_retries": int(stop.get("blue_retries", 1)),
        "probe_timeout_seconds": int(stop.get("probe_timeout_seconds", 45)),
        "verify_fail_before": bool(stop.get("verify_fail_before", True)),
        "clean_runs": int(stop.get("clean_runs", 2)),
        "require_human_review": bool(stop.get("require_human_review", True)),
    }
    store = Store(Path(args.artifacts).resolve())
    catalog = Catalog(REPO_ROOT / "ci" / "probes" / "catalog.json", REPO_ROOT)
    heldout_probes = load_heldout_probes(args.heldout_dir)
    if heldout_probes:
        log(f"loaded {len(heldout_probes)} held-out probe(s) (hidden from agents)")
    open_issue_probes = load_open_issue_probes(catalog)
    if open_issue_probes:
        log("open tracker issue probe priorities: " + ", ".join(open_issue_probes))
    llm = make_llm(args)
    bridge = make_bridge(args)
    runner = ProbeRunner(bridge, store, REPO_ROOT, store.state.setdefault("probe_cache", {}),
                         timeout_default=rules["probe_timeout_seconds"])
    started = time.monotonic()
    stale_rounds = 0
    executed = 0
    stop_reason = "max_rounds"
    start_round = int(store.state.get("round", 0))
    pr_ctx: Dict[str, Any] = {"branch": None, "pr_url": None, "findings": []}

    try:
        for round_no in range(start_round + 1, start_round + rules["max_rounds"] + 1):
            if (time.monotonic() - started) / 60 > rules["wall_clock_minutes"]:
                stop_reason = "wall_clock"
                break
            remaining_total = rules["max_probes_total"] - executed
            if remaining_total <= 0:
                stop_reason = "max_probes_total"
                break
            store.state["round"] = round_no
            log(f"round {round_no}: selecting probes")
            prior = store.state["findings"]
            existing, proposals = red_round(
                llm, catalog, store, round_no=round_no,
                workers=rules["red_workers"],
                max_probes=rules["max_probes_per_round"],
                prior=prior,
            )
            probes: List[Dict[str, Any]] = []
            seen_ids = set()
            # Open tracker issues are re-tested first, before the LLM's
            # ad-hoc existing_probes selection can crowd them out.
            for pid in open_issue_probes:
                probe = catalog.get(pid)
                if probe is None or probe["id"] in seen_ids:
                    continue
                seen_ids.add(probe["id"])
                probes.append(probe)
            for probe in existing + proposals:
                if probe["id"] in seen_ids:
                    continue
                seen_ids.add(probe["id"])
                probes.append(probe)
            probes = probes[:rules["max_probes_per_round"]]
            probes = probes[:remaining_total]
            if not probes:
                stop_reason = "no_probes"
                break
            log(f"round {round_no}: executing {len(probes)} probes: "
                f"{', '.join(p['id'] for p in probes)}")
            try:
                pairs = runner.run_batch(
                    probes, round_no=round_no, clean_runs=rules["clean_runs"],
                )
            except VMBridgeError as exc:
                log(f"round {round_no}: VM infrastructure error: {exc}")
                for probe in probes:
                    store.state.setdefault("probe_errors", []).append(
                        {"probe_id": probe["id"], "round": round_no, "error": str(exc)}
                    )
                stop_reason = "vm_error"
                break
            executed += len(probes)
            new_findings = 0
            known_ids = {f["finding_id"] for f in store.state.get("findings", [])}
            for probe, verdict in pairs:
                (store.root / "probe-results" / f"{probe['id']}.verdict.json").write_text(
                    json.dumps(verdict, indent=2, sort_keys=True) + "\n"
                )
                ev = verdict.get("evidence")
                if verdict.get("verdict") == "pass" or not ev:
                    log(f"  {probe['id']}: pass")
                    continue
                errs = oracle_mod.validate_evidence(ev)
                if errs:
                    log(f"oracle evidence invalid for {probe['id']}: {errs}")
                    continue
                if ev["finding_id"] in known_ids:
                    log(f"  {probe['id']}: verdict={ev['verdict']} (already recorded {ev['finding_id']})")
                    continue
                if ev["verdict"] in ("confirmed_leak", "probable"):
                    original = dict(ev)
                    refined = referee_finding(llm, ev, probe, store)
                    if oracle_mod.validate_evidence(refined):
                        log(f"referee output invalid for {ev['finding_id']}; keeping oracle evidence")
                    else:
                        ev = refined
                    if not oracle_mod.validate_evidence(ev):
                        ev = original
                store.write_finding(ev)
                known_ids.add(ev["finding_id"])
                if ev["verdict"] in ("confirmed_leak", "probable"):
                    new_findings += 1
                store.save()
                log(f"  {probe['id']}: verdict={ev['verdict']} severity={ev['severity']} "
                    f"confidence={ev['confidence']} file={ev.get('suspected_file')}:"
                    f"{ev.get('suspected_line')}")
            store.write_scoreboard({"round": round_no, "probes_executed": executed})
            store.save()

            # Blue pass on all unhandled confirmed/probable findings.
            findings_pool = load_patchable_findings(store)
            for finding in select_patches(findings_pool, store.state.get("patches", [])):
                log(f"blue: patching {finding['finding_id']} ({finding['probe_id']})")
                prior_attempts = [
                    p for p in store.state.get("patches", [])
                    if p.get("finding_id") == finding["finding_id"]
                ]
                result = run_blue(
                    llm=llm, finding=finding, bridge=bridge, store=store,
                    suite=args.suite, retries=rules["blue_retries"],
                    verify_fail_before=rules["verify_fail_before"],
                    no_pr=args.no_pr,
                    pr_ctx=pr_ctx if not args.no_pr else None,
                    heldout_probes=heldout_probes,
                    round_no=round_no,
                    prior_attempts=prior_attempts,
                )
                store.state.setdefault("patches", []).append(result)
                for detail in result.get("details", []):
                    log(f"  blue rejected: {detail}")
                if result["status"] == "validated":
                    commit_info = result.get("commit") or {}
                    commit_ref = commit_info.get("commit_sha") or commit_info.get("branch") or ""
                    finding["patch_commit"] = commit_ref
                    if result.get("regression"):
                        finding["reproducer"] = f"test/regression/{result['regression']}.sh"
                    store.write_finding(finding)
                    for meta in store.state.get("findings", []):
                        if meta.get("finding_id") == finding["finding_id"]:
                            meta["patch_commit"] = commit_ref
                    log(f"  blue validated: regression={result.get('regression')} "
                        f"commit={commit_ref or '(no-pr)'} pr={(commit_info.get('pr_url') or '')}")
                store.write_scoreboard({"round": round_no, "probes_executed": executed})
                store.save()

            if new_findings == 0:
                stale_rounds += 1
                if stale_rounds >= rules["no_new_findings_rounds"]:
                    stop_reason = "no_new_findings"
                    break
            else:
                stale_rounds = 0
    finally:
        try:
            if args.keep_vms:
                bridge.stop_cell()
            else:
                bridge.cleanup_agentic_snapshots()
        except VMBridgeError as exc:
            log(f"cleanup warning: {exc}")
        store.write_scoreboard({
            "stop_reason": stop_reason,
            "probes_executed": executed,
            "round": store.state.get("round", 0),
        })
        store.save()
    gate = evaluate_gate(
        store.state.get("findings", []),
        store.state.get("patches", []),
    )
    gate["stop_reason"] = stop_reason
    gate["probes_executed"] = executed
    (store.root / "gate.json").write_text(
        json.dumps(gate, indent=2, sort_keys=True) + "\n"
    )
    log(
        "agentic CI gate: "
        f"{'FAIL' if gate['fail'] else 'PASS'} "
        f"detected={gate['detected']} confirmed={gate['confirmed']} "
        f"probable={gate['probable']} patched={gate['patched']} "
        f"unpatched={gate['unpatched']}"
    )
    log(f"loop finished: {stop_reason} after {executed} probes")
    return 1 if stop_reason == "vm_error" or gate["fail"] else 0


def dry_run(args: argparse.Namespace) -> int:
    stop = load_yaml(HERE / "stop_rules.yaml")
    catalog = Catalog(REPO_ROOT / "ci" / "probes" / "catalog.json", REPO_ROOT)
    heldout_probes = load_heldout_probes(args.heldout_dir)
    out = Path(args.artifacts).resolve()
    out.mkdir(parents=True, exist_ok=True)
    plan = {
        "generated_at": utc_now(),
        "mode": "dry-run",
        "repo": str(REPO_ROOT),
        "cell": args.cell,
        "kernel": args.kernel,
        "stop_rules": stop,
        "prompts": {
            name: sha256_text((HERE / name).read_text(encoding="utf-8"))[:16]
            for name in ("red_prompt.md", "blue_prompt.md", "research_prompt.md", "referee_prompt.md")
        },
        "probes": [
            {"id": p["id"], "surface": p["surface"], "oracle_mode": p["oracle_mode"],
             "severity": p["severity"], "script_sha256": sha256_text(Path(p["script_path"]).read_text(encoding="utf-8"))[:16]}
            for p in catalog.select(int(stop.get("max_probes_per_round", 12)))
        ],
        "heldout_probes": len(heldout_probes),
        "schema": "ok" if json.loads((HERE / "schema.json").read_text()).get("$ref") else "invalid",
        "results_dir_writable": os.access(out, os.W_OK),
        "llm_env": {
            "api_key_set": bool(os.environ.get("AGENT_LLM_API_KEY")),
            "base_url": os.environ.get("AGENT_LLM_BASE_URL", "http://127.0.0.1:11434/v1"),
            "model": os.environ.get("AGENT_LLM_MODEL", args.model or "gpt-4.1-mini"),
            "fallback_models": _csv_env("AGENT_LLM_FALLBACK_MODELS"),
            "fallback_base_url": os.environ.get("AGENT_LLM_FALLBACK_BASE_URL", ""),
            "fallback_api_keys_set": sum(
                bool(os.environ.get(name))
                for name in ("AGENT_LLM_FALLBACK_API_KEY", "AGENT_LLM_FALLBACK_API_KEY_2")
            ),
            "fallback_provider_models": _csv_env("AGENT_LLM_FALLBACK_PROVIDER_MODELS"),
        },
    }
    (out / "plan.json").write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n")
    print(json.dumps(plan, indent=2, sort_keys=True))
    return 0


def research_mode(args: argparse.Namespace) -> int:
    store = Store(Path(args.artifacts).resolve())
    record = run_research(make_llm(args), store)
    print(json.dumps(record, indent=2, sort_keys=True))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Agentic red/blue recursion harness")
    ap.add_argument("--mode", choices=["dry-run", "loop", "research"], default="dry-run")
    ap.add_argument("--cell", type=int, default=int(os.environ.get("AGENTIC_CELL", "1")))
    ap.add_argument("--kernel", default=os.environ.get("AGENTIC_KERNEL", "unknown"))
    ap.add_argument("--suite", default=os.environ.get("AGENTIC_SUITE", "all"))
    ap.add_argument("--base-snapshot", default=os.environ.get("CI_SNAPSHOT", "ci-clean"))
    ap.add_argument("--probe-timeout", type=int, default=45)
    ap.add_argument("--wait-timeout", type=int, default=360)
    ap.add_argument("--artifacts", default=str(REPO_ROOT / "artifacts" / "agentic"))
    ap.add_argument("--model", default="")
    ap.add_argument("--no-pr", action="store_true", help="validate patches without creating branches/PRs")
    ap.add_argument("--keep-vms", action="store_true", help="stop VMs but keep agentic snapshots")
    ap.add_argument(
        "--heldout-dir",
        default=os.environ.get("AGENTIC_HELDOUT_DIR", ""),
        help="external directory of held-out probes (never shown to agents)",
    )
    args = ap.parse_args(argv)
    if args.mode == "dry-run":
        return dry_run(args)
    if args.mode == "research":
        return research_mode(args)
    return loop(args)


if __name__ == "__main__":
    sys.exit(main())
