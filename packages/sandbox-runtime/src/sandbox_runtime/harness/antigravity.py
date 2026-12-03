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
import ipaddress
import json
import os
import re
import socket
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from ..harness_stager import HarnessHandoff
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
MAX_RAW_INPUT_DEPTH = 6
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
_TILDE_PATH_RE = re.compile(r"^~[^\\/]*(?:[\\/]|$)")
_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_STRUCTURAL_PATH_KEYS = frozenset(
    {
        "path",
        "file",
        "file_path",
        "filepath",
        "filename",
        "uri",
        "src",
        "source",
        "dest",
        "destination",
        "target",
        "target_file",
        "targetfile",
        "old_path",
        "new_path",
        "search_path",
        "directory",
        "dir",
        "cwd",
        "root",
        "paths",
        "files",
    }
)
_STRUCTURAL_URL_KEYS = frozenset({"url", "uri", "href", "endpoint", "urls", "target"})
_PROSE_VALUE_KEYS = frozenset(
    {"text", "oldtext", "newtext", "old_string", "new_string", "description", "reason", "query"}
)
_PATH_KEY_SUFFIX_RE = re.compile(r"(?:^|_)(?:path|file|dir|uri|source|dest|target|cwd|root)s?$")
_PATH_VALUE_RE = re.compile(r"^(?:file://|~/|/|\.\.(?:[\\/]|$)|[A-Za-z]:[\\/])")
_STRIPPED_ENV_PREFIXES = (
    "ANTHROPIC_",
    "OPENAI_",
    "CODEX_",
    "MODAL_",
    "OTEL_",
    "OI_MCP_",
    "CLAUDE_CODE_",
    "XAI_",
)


def resolve_antigravity_config_dir() -> Path:
    """Per-sandbox Antigravity directory outside every repository."""
    return Path.home() / DEFAULT_ANTIGRAVITY_CONFIG_DIR_NAME


def resolve_antigravity_handoff_path(config_dir: Path | None = None) -> Path:
    """Non-secret supervisor-to-bridge handoff file for the Antigravity harness."""
    return (config_dir or resolve_antigravity_config_dir()) / "handoff.json"


def _clean_antigravity_env(parent: Mapping[str, str]) -> dict[str, str]:
    """Strip unrelated provider/telemetry env and suppress ADK/OTel span body export (B7)."""
    env = {
        key: value for key, value in parent.items() if not key.startswith(_STRIPPED_ENV_PREFIXES)
    }
    env["OTEL_SDK_DISABLED"] = "true"
    env["ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS"] = "false"
    return env


def _pick_option_id(options: object, decision: str) -> str | None:
    if not isinstance(options, list):
        return None
    # P6: never escalate from allow_once to persistent allow_always.
    preferred = ("allow_once",) if decision == "allow" else ("reject_once", "reject_always")
    for target_kind in preferred:
        for opt in options:
            if isinstance(opt, dict) and opt.get("kind") == target_kind:
                option_id = opt.get("optionId")
                if isinstance(option_id, str) and option_id:
                    return option_id
    return None


def _resolve_inside_workspace(candidate: str, workspace_root: Path) -> tuple[bool, Path | None]:
    """Resolve `candidate` component-by-component so `link/..` cannot mask symlink escapes."""
    try:
        root = workspace_root.resolve(strict=False)
        raw = Path(candidate)
        if raw.is_absolute():
            current = Path(raw.anchor).resolve(strict=False)
            parts = raw.parts[1:]
        else:
            current = root
            parts = raw.parts

        missing_tail: list[str] = []
        for part in parts:
            if not part or part == ".":
                continue
            if part == "..":
                if missing_tail:
                    missing_tail.pop()
                else:
                    current = current.parent
                continue
            if missing_tail:
                missing_tail.append(part)
                continue
            next_path = current / part
            if next_path.is_symlink():
                # strict=True fails closed on symlink loops (ELOOP) and dangling targets.
                current = next_path.resolve(strict=True)
            elif next_path.exists():
                current = next_path
            else:
                missing_tail.append(part)

        resolved = current.joinpath(*missing_tail) if missing_tail else current
        return resolved.is_relative_to(root), resolved
    except (OSError, RuntimeError):
        return False, None


class _InputDepthError(ValueError):
    """Raised when tool input exceeds the structural inspection depth limit."""


def _extract_tree_strings(
    value: object,
    *,
    is_target_key: Any,
    match_scalar: Any,
    strip_scalar: bool,
    ignore_prose_keys: bool,
    depth: int = 0,
    in_prose_key: bool = False,
) -> list[str]:
    if depth > MAX_RAW_INPUT_DEPTH:
        raise _InputDepthError("raw_input_depth_exceeded")
    if value is None:
        return []
    if isinstance(value, str):
        if not in_prose_key and match_scalar(value):
            return [value.strip() if strip_scalar else value]
        return []
    if isinstance(value, list):
        out: list[str] = []
        for item in value:
            out.extend(
                _extract_tree_strings(
                    item,
                    is_target_key=is_target_key,
                    match_scalar=match_scalar,
                    strip_scalar=strip_scalar,
                    ignore_prose_keys=ignore_prose_keys,
                    depth=depth + 1,
                    in_prose_key=in_prose_key,
                )
            )
        return out
    if not isinstance(value, Mapping):
        return []
    out = []
    for key, entry in value.items():
        key_l = key.lower() if isinstance(key, str) else ""
        if key_l and is_target_key(key_l):
            if isinstance(entry, str):
                out.append(entry.strip() if strip_scalar else entry)
                continue
            if isinstance(entry, list):
                for item in entry:
                    if isinstance(item, str):
                        out.append(item.strip() if strip_scalar else item)
                    elif isinstance(item, (Mapping, list)):
                        out.extend(
                            _extract_tree_strings(
                                item,
                                is_target_key=is_target_key,
                                match_scalar=match_scalar,
                                strip_scalar=strip_scalar,
                                ignore_prose_keys=ignore_prose_keys,
                                depth=depth + 1,
                            )
                        )
                continue
        out.extend(
            _extract_tree_strings(
                entry,
                is_target_key=is_target_key,
                match_scalar=match_scalar,
                strip_scalar=strip_scalar,
                ignore_prose_keys=ignore_prose_keys,
                depth=depth + 1,
                in_prose_key=ignore_prose_keys and key_l in _PROSE_VALUE_KEYS,
            )
        )
    return out


def _is_path_key(key_l: str) -> bool:
    return key_l in _STRUCTURAL_PATH_KEYS or bool(_PATH_KEY_SUFFIX_RE.search(key_l))


def _is_global_public_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return _is_global_public_ip(addr.ipv4_mapped)
        if addr.sixtofour is not None:
            return _is_global_public_ip(addr.sixtofour)
        if addr.teredo is not None:
            return False
    return (
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def _is_public_https_url(raw_url: str) -> bool:
    try:
        parsed = urlsplit(raw_url.strip())
    except ValueError:
        return False
    if parsed.scheme.lower() != "https" or parsed.username or parsed.password:
        return False
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host or host == "localhost":
        return False
    if host.endswith((".local", ".internal", ".localhost", ".arpa")):
        return False
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        if "%" in host:
            return False
        try:
            packed = socket.inet_aton(host)
        except OSError:
            return "." in host
        return _is_global_public_ip(ipaddress.IPv4Address(packed))
    return _is_global_public_ip(addr)


def evaluate_acp_permission_request(
    params: Mapping[str, Any], workspace_root: Path
) -> tuple[bool, str, str | None]:
    """P6 fail-closed evaluator for ACP ``session/request_permission``.

    Inspects ONLY ``toolCall.kind``, ``toolCall.locations``, and ``toolCall.content`` /
    ``rawInput``. Never inspects ``toolCall.title``.
    """
    options = params.get("options")

    def reject(reason: str) -> tuple[bool, str, str | None]:
        return False, reason, _pick_option_id(options, "reject")

    tool_call = params.get("toolCall")
    if not isinstance(tool_call, Mapping):
        return reject("tool_call_missing")

    raw_kind = tool_call.get("kind")
    if not isinstance(raw_kind, str) or not raw_kind.strip():
        return reject("tool_kind_missing")
    kind = raw_kind.strip().lower()
    is_fs_read = kind in _FILESYSTEM_READ_KINDS
    is_remote_read = kind in _REMOTE_READ_KINDS
    is_mutating = kind in _MUTATING_WORKSPACE_KINDS
    if not is_fs_read and not is_remote_read and not is_mutating:
        return reject(f"unrecognised_or_disallowed_kind:{kind}")

    payload_parts: list[str] = []
    if tool_call.get("content") is not None:
        payload_parts.append(json.dumps(tool_call.get("content"), sort_keys=True))
    if tool_call.get("rawInput") is not None:
        payload_parts.append(json.dumps(tool_call.get("rawInput"), sort_keys=True))
    payload = "\n".join(payload_parts)
    if _SENSITIVE_CONTENT_RE.search(payload) or _SECRET_PATH_RE.search(payload):
        return reject("sensitive_content_blocked")

    raw_locations = tool_call.get("locations")
    if raw_locations is not None and not isinstance(raw_locations, list):
        return reject("locations_malformed")
    locations = raw_locations or []
    if is_mutating and not locations:
        return reject("mutating_tool_missing_locations")
    if is_fs_read and not locations:
        return reject("filesystem_tool_missing_locations")

    try:
        raw_input_paths = _extract_tree_strings(
            tool_call.get("rawInput"),
            is_target_key=_is_path_key,
            match_scalar=lambda s: bool(_PATH_VALUE_RE.match(s.strip())),
            strip_scalar=False,
            ignore_prose_keys=True,
        )
        content_paths = _extract_tree_strings(
            tool_call.get("content"),
            is_target_key=_is_path_key,
            match_scalar=lambda s: bool(_PATH_VALUE_RE.match(s.strip())),
            strip_scalar=False,
            ignore_prose_keys=True,
        )
        fetch_urls = (
            [
                *_extract_tree_strings(
                    tool_call.get("rawInput"),
                    is_target_key=lambda k: k in _STRUCTURAL_URL_KEYS,
                    match_scalar=lambda s: bool(_URL_SCHEME_RE.match(s.strip())),
                    strip_scalar=True,
                    ignore_prose_keys=False,
                ),
                *_extract_tree_strings(
                    tool_call.get("content"),
                    is_target_key=lambda k: k in _STRUCTURAL_URL_KEYS,
                    match_scalar=lambda s: bool(_URL_SCHEME_RE.match(s.strip())),
                    strip_scalar=True,
                    ignore_prose_keys=False,
                ),
            ]
            if is_remote_read
            else []
        )
    except _InputDepthError:
        return reject("raw_input_depth_exceeded")

    if is_remote_read:
        if _FILE_SCHEME_RE.search(payload):
            return reject("fetch_local_file_blocked")
        if not fetch_urls:
            return reject("fetch_url_missing")
        for url in fetch_urls:
            if not _is_public_https_url(url):
                return reject(f"fetch_url_blocked:{url}")

    candidate_paths: list[str] = []
    for loc in locations:
        loc_path = loc.get("path") if isinstance(loc, Mapping) else None
        if not isinstance(loc_path, str) or not loc_path.strip():
            return reject("location_path_missing")
        candidate_paths.append(loc_path.strip())
    for input_path in (*raw_input_paths, *content_paths):
        clean_input = input_path.strip()
        if not clean_input:
            return reject("location_path_missing")
        candidate_paths.append(clean_input)

    for clean_path in candidate_paths:
        if "\x00" in clean_path:
            return reject("location_null_byte_blocked")
        if _FILE_SCHEME_RE.search(clean_path):
            return reject("file_uri_blocked")
        if _TILDE_PATH_RE.match(clean_path):
            return reject("tilde_path_blocked")
        if _SECRET_PATH_RE.search(clean_path):
            return reject(f"secret_path_blocked:{clean_path}")
        inside, resolved = _resolve_inside_workspace(clean_path, workspace_root)
        if resolved is None:
            return reject(f"location_unresolvable:{clean_path}")
        if _SECRET_PATH_RE.search(str(resolved)):
            return reject(f"secret_path_blocked:{clean_path}")
        if not inside:
            return reject(f"location_outside_workspace:{clean_path}")

    allow_option = _pick_option_id(options, "allow")
    if allow_option is None:
        return reject("allow_once_unavailable")
    return True, f"p6_allowed:{kind}", allow_option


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
    """Minimal supervisor half: prepares config dir and workdir handoff for ``agy acp``."""

    def __init__(
        self,
        log: Any,
        config_dir: Path | None = None,
        *,
        handoff_path: Path | None = None,
    ) -> None:
        self._log = log
        self._config_dir = config_dir or resolve_antigravity_config_dir()
        self._handoff_path = handoff_path or resolve_antigravity_handoff_path(self._config_dir)

    async def start(self, repositories: Sequence[RepoEntry], workdir: Path) -> None:
        self._config_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._config_dir.chmod(0o700)
        HarnessHandoff(
            workdir=workdir,
            config_dir=self._config_dir,
            has_repository=bool(repositories),
        ).write(self._handoff_path)
        self._log.info(
            "antigravity.ready",
            config_dir=str(self._config_dir),
            workdir=str(workdir),
        )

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
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._updates: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        self._write_lock = asyncio.Lock()
        self._turn_lock = asyncio.Lock()
        self._next_id = 0
        self._supports_load = False

    async def open(self) -> None:
        if self._process is not None and self._process.returncode is None:
            return
        if self._process is not None or self._reader is not None:
            await self.close()
        self.session_id = None
        self._supports_load = False
        self._drain_pending_updates()

        command = validate_da5_launch(self.config.binary, self.config.extra_args)
        try:
            self._process = await asyncio.create_subprocess_exec(
                *command,
                cwd=self.config.workdir,
                env=_clean_antigravity_env(self._environ),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                start_new_session=True,
                limit=MAX_ACP_LINE_BYTES,
            )
        except OSError as exc:
            raise HarnessStartError(f"Failed to start Antigravity ACP server: {exc}") from exc

        self._reader = asyncio.create_task(self._read_loop(), name="agy-acp-reader")

        try:
            init_res = await self._request(
                "initialize",
                {"protocolVersion": 1, "clientCapabilities": {}},
                timeout_seconds=RPC_TIMEOUT_SECONDS,
            )
        except BaseException as exc:
            await self.close()
            if isinstance(exc, asyncio.CancelledError):
                raise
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
        reader = self._reader
        self._process = None
        self._reader = None
        try:
            if reader is not None and not reader.done():
                reader.cancel()
            if reader is not None:
                with contextlib.suppress(BaseException):
                    await reader
        finally:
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

    async def _emit_item(self, item: Mapping[str, Any], emit: EventSink) -> None:
        event = self._translate_update(item)
        if event is not None:
            await emit(event)

    async def run_prompt(self, prompt: HarnessPrompt, emit: EventSink) -> TurnOutcome:
        async with self._turn_lock:
            if not self.session_id:
                await self.create_session()
            assert self.session_id is not None

            max_duration = (
                self.limits.prompt_max_duration_seconds
                if prompt.max_duration_seconds is None
                else prompt.max_duration_seconds
            )
            if max_duration <= 0:
                return TurnOutcome.failed("Antigravity ACP prompt budget exhausted")

            self._drain_pending_updates()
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
            get_task: asyncio.Task[dict[str, Any] | None] | None = None

            async def _cancel_prompt() -> None:
                prompt_task.cancel()
                with contextlib.suppress(BaseException):
                    await self.abort()
                with contextlib.suppress(BaseException):
                    await prompt_task

            try:
                while not prompt_task.done():
                    get_task = asyncio.create_task(self._updates.get())
                    done, _ = await asyncio.wait(
                        {prompt_task, get_task},
                        timeout=self.limits.inactivity_timeout_seconds,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    if not done:
                        await _cancel_prompt()
                        return TurnOutcome.failed(
                            "Antigravity ACP turn timed out due to inactivity"
                        )
                    if get_task in done:
                        item = get_task.result()
                        get_task = None
                        if item is None:
                            break
                        await self._emit_item(item, emit)
                    else:
                        get_task.cancel()
                        with contextlib.suppress(asyncio.CancelledError):
                            await get_task
                        if not get_task.cancelled():
                            item = get_task.result()
                            get_task = None
                            if item is None:
                                break
                            await self._emit_item(item, emit)
                        else:
                            get_task = None

                while not self._updates.empty():
                    item = self._updates.get_nowait()
                    if item is not None:
                        await self._emit_item(item, emit)

                result = await prompt_task
            except asyncio.CancelledError:
                await _cancel_prompt()
                raise
            except TimeoutError:
                await _cancel_prompt()
                return TurnOutcome.failed("Antigravity ACP turn exceeded max duration")
            except Exception as exc:
                await _cancel_prompt()
                return TurnOutcome.failed(str(exc) or exc.__class__.__name__)
            finally:
                if get_task is not None and not get_task.done():
                    get_task.cancel()
                    with contextlib.suppress(BaseException):
                        await get_task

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
            while True:
                try:
                    raw = await self._process.stdout.readline()
                except ValueError as exc:
                    self.log.warn("antigravity.acp_line_oversized", reason=str(exc))
                    continue
                if not raw:
                    break
                text = raw.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    msg = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if not isinstance(msg, dict):
                    continue
                raw_id = msg.get("id")
                if "id" in msg and ("result" in msg or "error" in msg):
                    fut = self._pending.get(raw_id) if type(raw_id) is int else None
                    if fut is not None and not fut.done():
                        err_obj = msg.get("error")
                        if err_obj is not None:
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
                elif "id" in msg and "method" in msg:
                    if type(raw_id) in (int, str):
                        await self._send(
                            {
                                "jsonrpc": "2.0",
                                "id": raw_id,
                                "error": {
                                    "code": -32601,
                                    "message": f"Method not found: {msg.get('method')}",
                                },
                            }
                        )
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
