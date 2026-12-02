"""Native Antigravity ACP harness (DA4 / TE-09wde9.7, D-DAP-ANTIGRAVITY-HARNESS-2026-11-001).

Speaks ACP v1 JSON-RPC 2.0 over stdio to official unmodified ``agy acp --stdio``
inside a persistent per-member sandbox:
- DA5: official ``agy`` only, direct sandbox sign-in only (no token copying/proxy),
  sequential low-frequency lock, no ``--dangerously-skip-permissions``.
- P6: ``session/request_permission`` answered fail-closed from structural ``toolCall``
  fields (``kind``, ``locations``, ``content``) only — NEVER ``toolCall.title``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..process_output import terminate_owned_subprocess
from .base import (
    BridgeEvent,
    EventSink,
    HarnessId,
    HarnessPrompt,
    HarnessStartError,
    PromptLimits,
    TurnOutcome,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ..repo_config import RepoEntry

AGY_BINARY = "agy"
DEFAULT_ANTIGRAVITY_CONFIG_DIR_NAME = ".openinspect/antigravity"
MAX_ACP_LINE_BYTES = 4 * 1024 * 1024
RPC_TIMEOUT_SECONDS = 30.0
STOP_TIMEOUT_SECONDS = 5.0

_FILESYSTEM_READ_KINDS = frozenset({"read", "search"})
_REMOTE_READ_KINDS = frozenset({"fetch"})
_MUTATING_WORKSPACE_KINDS = frozenset({"edit", "write"})
_SECRET_PATH_RE = re.compile(
    r"(?:^|[\\/])(?:\.env(?:\.[^\\/]*)?|\.git[\\/](?:credentials|config)|secrets?|vault|tigereye-secrets|auth\.json)(?:$|[\\/])",
    re.IGNORECASE,
)
_SENSITIVE_CONTENT_RE = re.compile(
    r"(?:/run/tigereye-secrets|/vault/secrets|\bchmod\s+777\b|\brm\s+-rf\s+/|\bcurl\b[^|\n]*\|\s*(?:ba)?sh\b)",
    re.IGNORECASE,
)
_FILE_SCHEME_RE = re.compile(r"\bfile://", re.IGNORECASE)
_STRUCTURAL_PATH_KEYS = frozenset(
    {
        "path",
        "file_path",
        "filepath",
        "target_file",
        "targetfile",
        "directory",
        "dir",
        "cwd",
        "root",
        "paths",
        "files",
    }
)


def resolve_antigravity_config_dir() -> Path:
    """Per-sandbox Antigravity directory outside every repository."""
    return Path.home() / DEFAULT_ANTIGRAVITY_CONFIG_DIR_NAME


def _pick_option_id(options: object, decision: str) -> str | None:
    if not isinstance(options, list):
        return None
    preferred = (
        ("allow_once", "allow_always") if decision == "allow" else ("reject_once", "reject_always")
    )
    for target_kind in preferred:
        for opt in options:
            if isinstance(opt, dict) and opt.get("kind") == target_kind:
                option_id = opt.get("optionId")
                if isinstance(option_id, str) and option_id:
                    return option_id
    return None


def _resolve_inside_workspace(candidate: str, workspace_root: Path) -> tuple[bool, Path | None]:
    try:
        root = workspace_root.resolve()
        raw = Path(candidate)
        resolved = raw.resolve() if raw.is_absolute() else (root / raw).resolve()
        return resolved.is_relative_to(root), resolved
    except OSError:
        return False, None


def _extract_input_paths(value: object, depth: int = 0) -> list[str]:
    if depth > 6 or value is None:
        return []
    if isinstance(value, list):
        out: list[str] = []
        for item in value:
            out.extend(_extract_input_paths(item, depth + 1))
        return out
    if not isinstance(value, Mapping):
        return []
    out = []
    for key, entry in value.items():
        if isinstance(key, str) and key.lower() in _STRUCTURAL_PATH_KEYS:
            if isinstance(entry, str):
                out.append(entry)
            elif isinstance(entry, list):
                out.extend(item for item in entry if isinstance(item, str))
        if isinstance(entry, (Mapping, list)):
            out.extend(_extract_input_paths(entry, depth + 1))
    return out


def evaluate_acp_permission_request(
    params: Mapping[str, Any], workspace_root: Path
) -> tuple[bool, str, str | None]:
    """P6 fail-closed evaluator for ACP ``session/request_permission``.

    Inspects ONLY ``toolCall.kind``, ``toolCall.locations``, and ``toolCall.content`` /
    ``rawInput``. Never inspects ``toolCall.title``.
    """
    options = params.get("options")
    tool_call = params.get("toolCall")
    if not isinstance(tool_call, Mapping):
        return False, "tool_call_missing", _pick_option_id(options, "reject")

    raw_kind = tool_call.get("kind")
    if not isinstance(raw_kind, str) or not raw_kind.strip():
        return False, "tool_kind_missing", _pick_option_id(options, "reject")
    kind = raw_kind.strip().lower()
    is_fs_read = kind in _FILESYSTEM_READ_KINDS
    is_remote_read = kind in _REMOTE_READ_KINDS
    is_mutating = kind in _MUTATING_WORKSPACE_KINDS
    if not is_fs_read and not is_remote_read and not is_mutating:
        return False, f"unrecognised_or_disallowed_kind:{kind}", _pick_option_id(options, "reject")

    payload_parts: list[str] = []
    if tool_call.get("content") is not None:
        payload_parts.append(json.dumps(tool_call.get("content"), sort_keys=True))
    if tool_call.get("rawInput") is not None:
        payload_parts.append(json.dumps(tool_call.get("rawInput"), sort_keys=True))
    payload = "\n".join(payload_parts)
    if _SENSITIVE_CONTENT_RE.search(payload) or _SECRET_PATH_RE.search(payload):
        return False, "sensitive_content_blocked", _pick_option_id(options, "reject")
    if is_remote_read and _FILE_SCHEME_RE.search(payload):
        return False, "fetch_local_file_blocked", _pick_option_id(options, "reject")

    raw_locations = tool_call.get("locations")
    locations = raw_locations if isinstance(raw_locations, list) else []
    if is_mutating and not locations:
        return False, "mutating_tool_missing_locations", _pick_option_id(options, "reject")
    if is_fs_read and not locations:
        return False, "filesystem_tool_missing_locations", _pick_option_id(options, "reject")

    candidate_paths: list[str] = []
    for loc in locations:
        loc_path = loc.get("path") if isinstance(loc, Mapping) else None
        if not isinstance(loc_path, str) or not loc_path.strip():
            return False, "location_path_missing", _pick_option_id(options, "reject")
        candidate_paths.append(loc_path.strip())
    for input_path in _extract_input_paths(tool_call.get("rawInput")):
        clean_input = input_path.strip()
        if not clean_input:
            return False, "location_path_missing", _pick_option_id(options, "reject")
        candidate_paths.append(clean_input)

    for clean_path in candidate_paths:
        if "\x00" in clean_path:
            return False, "location_null_byte_blocked", _pick_option_id(options, "reject")
        if _SECRET_PATH_RE.search(clean_path):
            return False, f"secret_path_blocked:{clean_path}", _pick_option_id(options, "reject")
        inside, resolved = _resolve_inside_workspace(clean_path, workspace_root)
        if resolved is None:
            return (
                False,
                f"location_unresolvable:{clean_path}",
                _pick_option_id(options, "reject"),
            )
        if _SECRET_PATH_RE.search(str(resolved)):
            return False, f"secret_path_blocked:{clean_path}", _pick_option_id(options, "reject")
        if not inside:
            return (
                False,
                f"location_outside_workspace:{clean_path}",
                _pick_option_id(options, "reject"),
            )

    return True, f"p6_allowed:{kind}", _pick_option_id(options, "allow")


def validate_da5_launch(binary: str, extra_args: Sequence[str] = ()) -> tuple[str, ...]:
    """Enforce DA5 launch invariants: official ``agy`` only, never ``--dangerously-skip-permissions``."""
    base = Path(binary).name.lower()
    if base not in {"agy", "agy.exe"}:
        raise HarnessStartError(f"DA5 forbids non-official Antigravity binary: {binary!r}")
    for arg in extra_args:
        if "dangerously-skip-permissions" in arg:
            raise HarnessStartError(
                "DA5 forbids --dangerously-skip-permissions in Open-Inspect Antigravity harness"
            )
    return (binary, "acp", "--stdio", *extra_args)


class AntigravityProcessOwner:
    """Minimal supervisor half: prepares the per-sandbox state dir for ``agy acp``."""

    def __init__(self, log: Any, config_dir: Path | None = None) -> None:
        self._log = log
        self._config_dir = config_dir or resolve_antigravity_config_dir()

    async def start(self, repositories: Sequence[RepoEntry], workdir: Path) -> None:
        _ = repositories, workdir
        self._config_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._config_dir.chmod(0o700)
        self._log.info("antigravity.ready", config_dir=str(self._config_dir))

    async def stop(self) -> None:
        return None

    def exit_code(self) -> int | None:
        return None


@dataclass(frozen=True)
class AntigravityHarnessConfig:
    workdir: Path
    binary: str = AGY_BINARY
    extra_args: tuple[str, ...] = ()


class AntigravityAcpHarness:
    """Native ``agy acp --stdio`` AgentHarness (DA4/DA5/P6)."""

    id = HarnessId.ANTIGRAVITY

    def __init__(
        self,
        *,
        config: AntigravityHarnessConfig,
        log: Any,
        limits: PromptLimits,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        self.config = config
        self.log = log
        self.limits = limits
        self._environ = dict(os.environ if environ is None else environ)
        self.session_id: str | None = None
        self._process: asyncio.subprocess.Process | None = None
        self._reader: asyncio.Task[None] | None = None
        self._stderr: asyncio.Task[None] | None = None
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._updates: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        self._write_lock = asyncio.Lock()
        self._turn_lock = asyncio.Lock()
        self._next_id = 0
        self._supports_load = False

    async def open(self) -> None:
        if self._process is not None and self._process.returncode is None:
            return
        command = validate_da5_launch(self.config.binary, self.config.extra_args)
        try:
            self._process = await asyncio.create_subprocess_exec(
                *command,
                cwd=self.config.workdir,
                env=self._environ,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                start_new_session=True,
                limit=MAX_ACP_LINE_BYTES,
            )
        except OSError as exc:
            raise HarnessStartError(f"Failed to start Antigravity ACP server: {exc}") from exc

        self._reader = asyncio.create_task(self._read_loop(), name="agy-acp-reader")
        self._stderr = asyncio.create_task(self._drain_stderr(), name="agy-acp-stderr")

        try:
            init_res = await self._request(
                "initialize",
                {"protocolVersion": 1, "clientCapabilities": {}},
                timeout_seconds=RPC_TIMEOUT_SECONDS,
            )
        except Exception as exc:
            await self.close()
            raise HarnessStartError(f"Antigravity ACP initialize failed: {exc}") from exc

        if init_res.get("protocolVersion") != 1:
            await self.close()
            raise HarnessStartError("Antigravity ACP server rejected protocolVersion 1")

        caps = init_res.get("agentCapabilities")
        if isinstance(caps, Mapping):
            sess_caps = caps.get("sessionCapabilities")
            self._supports_load = bool(caps.get("loadSession")) or (
                isinstance(sess_caps, Mapping) and ("load" in sess_caps or "resume" in sess_caps)
            )

    async def close(self) -> None:
        proc = self._process
        self._process = None
        for task in (self._reader, self._stderr):
            if task is not None and not task.done():
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
        self._reader = None
        self._stderr = None
        if proc is not None and proc.returncode is None:
            await terminate_owned_subprocess(proc, terminate_grace_seconds=STOP_TIMEOUT_SECONDS)

    async def resume_session(self, persisted_id: str) -> bool:
        if not persisted_id or not self._supports_load:
            return False
        try:
            await self._request(
                "session/load",
                {"sessionId": persisted_id, "cwd": str(self.config.workdir), "mcpServers": []},
            )
        except Exception as exc:
            self.log.warn("antigravity.resume_failed", reason=str(exc))
            return False
        self.session_id = persisted_id
        return True

    async def create_session(self) -> None:
        result = await self._request(
            "session/new",
            {"cwd": str(self.config.workdir), "mcpServers": []},
        )
        sid = result.get("sessionId")
        if not isinstance(sid, str) or not sid:
            raise HarnessStartError("Antigravity ACP session/new returned no sessionId")
        self.session_id = sid

    async def run_prompt(self, prompt: HarnessPrompt, emit: EventSink) -> TurnOutcome:
        if not self.session_id:
            await self.create_session()
        assert self.session_id is not None

        async with self._turn_lock:
            self._drain_pending_updates()
            max_duration = prompt.max_duration_seconds or self.limits.prompt_max_duration_seconds
            prompt_task = asyncio.create_task(
                self._request(
                    "session/prompt",
                    {
                        "sessionId": self.session_id,
                        "prompt": [{"type": "text", "text": prompt.text}],
                    },
                    timeout_seconds=max_duration,
                ),
                name="agy-acp-prompt",
            )
            try:
                while not prompt_task.done():
                    get_task = asyncio.create_task(self._updates.get())
                    done, _ = await asyncio.wait(
                        {prompt_task, get_task},
                        timeout=self.limits.inactivity_timeout_seconds,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    if not done:
                        get_task.cancel()
                        with contextlib.suppress(asyncio.CancelledError):
                            await get_task
                        await self.abort()
                        return TurnOutcome.failed(
                            "Antigravity ACP turn timed out due to inactivity"
                        )
                    if get_task in done:
                        item = get_task.result()
                        if item is None:
                            break
                        event = self._translate_update(item)
                        if event is not None:
                            await emit(event)
                    else:
                        get_task.cancel()
                        with contextlib.suppress(asyncio.CancelledError):
                            await get_task

                while not self._updates.empty():
                    item = self._updates.get_nowait()
                    if item is not None:
                        event = self._translate_update(item)
                        if event is not None:
                            await emit(event)

                result = await prompt_task
            except asyncio.CancelledError:
                prompt_task.cancel()
                with contextlib.suppress(Exception):
                    await self.abort()
                raise
            except Exception as exc:
                return TurnOutcome.failed(str(exc))

            stop_reason = str(result.get("stopReason") or "end_turn")
            if stop_reason == "cancelled":
                return TurnOutcome(success=False, error="Turn cancelled", cancelled=True)
            if stop_reason == "refusal":
                return TurnOutcome.failed("Antigravity ACP turn refused")
            return TurnOutcome.ok()

    async def abort(self) -> bool:
        if not self.session_id or self._process is None or self._process.returncode is not None:
            return False
        try:
            await self._send(
                {
                    "jsonrpc": "2.0",
                    "method": "session/cancel",
                    "params": {"sessionId": self.session_id},
                }
            )
        except (RuntimeError, OSError):
            return False
        return True

    async def stop_execution(self, timeout_seconds: float) -> bool:
        await self.abort()
        proc = self._process
        if proc is None or proc.returncode is not None:
            return True
        await terminate_owned_subprocess(proc, terminate_grace_seconds=timeout_seconds)
        return proc.returncode is not None

    def _drain_pending_updates(self) -> None:
        while not self._updates.empty():
            self._updates.get_nowait()

    def _translate_update(self, notification: Mapping[str, Any]) -> BridgeEvent | None:
        update = notification.get("update")
        if not isinstance(update, Mapping):
            return None
        kind = update.get("sessionUpdate")
        if kind == "agent_message_chunk":
            content = update.get("content")
            if isinstance(content, Mapping) and content.get("type") == "text":
                text = content.get("text")
                if isinstance(text, str) and text:
                    return {"type": "token", "text": text}
        if kind in {"tool_call", "tool_call_update"}:
            return {
                "type": "tool_call",
                "tool": str(update.get("kind") or "tool"),
                "callId": str(update.get("toolCallId") or ""),
                "status": str(update.get("status") or ""),
            }
        return None

    async def _send(self, payload: Mapping[str, Any]) -> None:
        proc = self._process
        if proc is None or proc.stdin is None:
            raise RuntimeError("Antigravity ACP process is not running")
        line = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        async with self._write_lock:
            proc.stdin.write(line)
            await proc.stdin.drain()

    async def _request(
        self,
        method: str,
        params: Mapping[str, Any],
        *,
        timeout_seconds: float = RPC_TIMEOUT_SECONDS,
    ) -> dict[str, Any]:
        self._next_id += 1
        req_id = self._next_id
        fut: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self._pending[req_id] = fut
        try:
            await self._send(
                {"jsonrpc": "2.0", "id": req_id, "method": method, "params": dict(params)}
            )
            return await asyncio.wait_for(fut, timeout=timeout_seconds)
        finally:
            self._pending.pop(req_id, None)

    async def _read_loop(self) -> None:
        assert self._process is not None and self._process.stdout is not None
        try:
            while raw := await self._process.stdout.readline():
                text = raw.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    msg = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if not isinstance(msg, dict):
                    continue
                if "id" in msg and ("result" in msg or "error" in msg):
                    fut = self._pending.get(int(msg["id"]))
                    if fut is not None and not fut.done():
                        if "error" in msg:
                            err_obj = msg["error"]
                            err_msg = (
                                err_obj.get("message")
                                if isinstance(err_obj, Mapping)
                                else str(err_obj)
                            )
                            fut.set_exception(RuntimeError(f"ACP error: {err_msg}"))
                        else:
                            res = msg.get("result")
                            fut.set_result(dict(res) if isinstance(res, Mapping) else {})
                elif msg.get("method") == "session/request_permission":
                    await self._handle_permission_request(msg)
                elif msg.get("method") == "session/update":
                    params = msg.get("params")
                    if isinstance(params, Mapping):
                        await self._updates.put(dict(params))
        finally:
            for fut in self._pending.values():
                if not fut.done():
                    fut.set_exception(RuntimeError("Antigravity ACP stream closed"))
            await self._updates.put(None)

    async def _handle_permission_request(self, msg: Mapping[str, Any]) -> None:
        req_id = msg.get("id")
        raw_params = msg.get("params")
        params: Mapping[str, Any] = raw_params if isinstance(raw_params, Mapping) else {}
        allowed, reason, option_id = evaluate_acp_permission_request(params, self.config.workdir)
        self.log.info("antigravity.permission_evaluated", allowed=allowed, reason=reason)
        if req_id is None:
            return
        if option_id is not None:
            outcome: dict[str, Any] = {"outcome": "selected", "optionId": option_id}
        else:
            outcome = {"outcome": "cancelled"}
        await self._send({"jsonrpc": "2.0", "id": req_id, "result": {"outcome": outcome}})

    async def _drain_stderr(self) -> None:
        assert self._process is not None and self._process.stderr is not None
        while await self._process.stderr.readline():
            pass
