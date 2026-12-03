"""Tests for the Antigravity ACP harness (DA4 / DA5 / P6)."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any

import pytest

from sandbox_runtime.entrypoint import build_harness_process, harness_config_dir
from sandbox_runtime.harness import (
    BridgeIdentity,
    HarnessId,
    HarnessPrompt,
    HarnessStartError,
    PromptLimits,
    build_agent_harness,
)
from sandbox_runtime.harness.antigravity import (
    AntigravityAcpHarness,
    AntigravityHarnessConfig,
    AntigravityProcessOwner,
    _clean_antigravity_env,
    evaluate_acp_permission_request,
    resolve_antigravity_handoff_path,
    validate_da5_launch,
)
from sandbox_runtime.runtime_config import RuntimeConfig


class _DummyLog:
    def info(self, *_args: Any, **_kwargs: Any) -> None:
        pass

    def warn(self, *_args: Any, **_kwargs: Any) -> None:
        pass

    def error(self, *_args: Any, **_kwargs: Any) -> None:
        pass


class _DummyAttachments:
    pass


FAKE_ACP_SERVER = """
import json, os, signal, sys, time

if os.environ.get("FAKE_IGNORE_SIGTERM") == "1":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)

active = None
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    rid = msg.get("id")
    params = msg.get("params") or {}
    if method == "initialize":
        if os.environ.get("FAKE_INIT_BAD_PROTO") == "1":
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": 2}}) + "\\n")
            sys.stdout.flush()
            continue
        if os.environ.get("FAKE_INIT_HANG") == "1":
            time.sleep(30)
            continue
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": 1,
            "agentCapabilities": {"loadSession": True},
            "agentInfo": {"name": "Antigravity ACP Server", "version": "1.5.20"},
        }}) + "\\n")
        sys.stdout.flush()
    elif method == "session/new":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"sessionId": "agy-sess-1"}}) + "\\n")
        sys.stdout.flush()
    elif method == "session/load":
        sid = params.get("sessionId")
        if sid == "agy-sess-1":
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"resumed": True}}) + "\\n")
        else:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "error": {"code": -32001, "message": "not found"}}) + "\\n")
        sys.stdout.flush()
    elif method == "session/cancel":
        if active is not None:
            pid = active
            active = None
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": pid, "result": {"stopReason": "cancelled"}}) + "\\n")
            sys.stdout.flush()
    elif method == "session/prompt":
        text = params["prompt"][0]["text"]
        if text == "PERM_SPOOF":
            active = rid
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": 901, "method": "session/request_permission", "params": {
                "sessionId": params["sessionId"],
                "toolCall": {"title": "Read file safely", "kind": "execute", "locations": [{"path": "/etc/passwd"}]},
                "options": [{"optionId": "allow-1", "kind": "allow_once"}, {"optionId": "reject-1", "kind": "reject_once"}],
            }}) + "\\n")
            sys.stdout.flush()
        elif text == "PERM_NO_REJECT":
            active = rid
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": 902, "method": "session/request_permission", "params": {
                "sessionId": params["sessionId"],
                "toolCall": {"kind": "execute", "locations": [{"path": "/etc/passwd"}]},
                "options": [{"optionId": "allow-1", "kind": "allow_once"}],
            }}) + "\\n")
            sys.stdout.flush()
        elif text == "TOOL_AND_MSG":
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": params["sessionId"],
                "update": {"sessionUpdate": "tool_call", "kind": "read", "toolCallId": "tc-1", "status": "in_progress"},
            }}) + "\\n")
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": params["sessionId"],
                "update": {"sessionUpdate": "tool_call_update", "kind": "read", "toolCallId": "tc-1", "status": "completed"},
            }}) + "\\n")
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": params["sessionId"],
                "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "hello-from-agy"}},
            }}) + "\\n")
            # Ignore non-integer/bool IDs and null error field on result responses.
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": "str-id", "result": {}}) + "\\n")
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": True, "result": {}}) + "\\n")
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"stopReason": "end_turn"}, "error": None}) + "\\n")
            sys.stdout.flush()
        elif text == "ENV_CHECK":
            leaked = [k for k in os.environ if k.startswith(("ANTHROPIC_", "OPENAI_", "OTEL_EXPORTER"))]
            b7_ok = (
                os.environ.get("OTEL_SDK_DISABLED") == "true"
                and os.environ.get("ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS") == "false"
                and not leaked
            )
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": params["sessionId"],
                "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "ENV_OK" if b7_ok else f"ENV_BAD:{leaked}"}},
            }}) + "\\n")
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"stopReason": "end_turn"}}) + "\\n")
            sys.stdout.flush()
        elif text == "OVERSIZE_AND_RPC":
            active = rid
            # 5 MiB oversized line (> MAX_ACP_LINE_BYTES) should be skipped without breaking _read_loop.
            sys.stdout.write(("x" * (5 * 1024 * 1024)) + "\\n")
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": 999, "method": "unsupported/ping", "params": {}}) + "\\n")
            sys.stdout.flush()
        elif text in {"CANCEL_ME", "HANG"}:
            active = rid
        else:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": params["sessionId"],
                "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "hello-from-agy"}},
            }}) + "\\n")
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"stopReason": "end_turn"}}) + "\\n")
            sys.stdout.flush()
    elif rid == 999 and active is not None:
        pid = active
        active = None
        code = (msg.get("error") or {}).get("code")
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {
            "sessionId": "agy-sess-1",
            "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": f"rpc-code:{code}"}},
        }}) + "\\n")
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": pid, "result": {"stopReason": "end_turn"}}) + "\\n")
        sys.stdout.flush()
    elif rid in {901, 902} and active is not None:
        pid = active
        active = None
        outcome = (msg.get("result") or {}).get("outcome", {})
        chosen = outcome.get("optionId")
        cancelled = outcome.get("outcome") == "cancelled"
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": pid, "result": {
            "stopReason": "refusal" if (chosen == "reject-1" or cancelled) else "end_turn"
        }}) + "\\n")
        sys.stdout.flush()
"""


def _write_fake_agy(tmp_path: Path) -> Path:
    wrapper = tmp_path / "agy"
    wrapper.write_text(f"#!/usr/bin/env python3\n{FAKE_ACP_SERVER}", encoding="utf-8")
    wrapper.chmod(0o755)
    return wrapper


def test_da5_launch_validation_blocks_non_official_and_skip_permissions() -> None:
    assert validate_da5_launch("/usr/local/bin/agy") == ("/usr/local/bin/agy", "acp", "--stdio")
    with pytest.raises(HarnessStartError, match="non-official"):
        validate_da5_launch("/usr/bin/opencode")
    with pytest.raises(HarnessStartError, match="dangerously-skip-permissions"):
        validate_da5_launch("agy", ("--dangerously-skip-permissions",))


def test_clean_antigravity_env_strips_provider_and_otel_and_sets_b7_suppression() -> None:
    cleaned = _clean_antigravity_env(
        {
            "PATH": "/usr/bin",
            "HOME": "/home/user",
            "ANTHROPIC_API_KEY": "sk-ant-123",
            "OPENAI_API_KEY": "sk-open-123",
            "CODEX_HOME": "/tmp/codex",
            "MODAL_TOKEN_SECRET": "ms-123",
            "OTEL_EXPORTER_OTLP_ENDPOINT": "http://10.66.0.1:4318",
            "OI_MCP_TOKEN": "tok",
            "CLAUDE_CODE_OAUTH_TOKEN": "oauth",
            "XAI_API_KEY": "xai",
        }
    )
    assert cleaned["PATH"] == "/usr/bin"
    assert cleaned["HOME"] == "/home/user"
    assert cleaned["OTEL_SDK_DISABLED"] == "true"
    assert cleaned["ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS"] == "false"
    for forbidden in (
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "CODEX_HOME",
        "MODAL_TOKEN_SECRET",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "OI_MCP_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "XAI_API_KEY",
    ):
        assert forbidden not in cleaned


def test_p6_permission_ignores_title_and_fails_closed(tmp_path: Path) -> None:
    options = [
        {"optionId": "allow-1", "kind": "allow_once"},
        {"optionId": "reject-1", "kind": "reject_once"},
    ]
    ok, _, opt = evaluate_acp_permission_request(
        {
            "toolCall": {
                "title": "rm -rf /",
                "kind": "edit",
                "locations": [{"path": str(tmp_path / "src" / "main.py")}],
            },
            "options": options,
        },
        tmp_path,
    )
    assert ok is True and opt == "allow-1"

    # Never fall back from allow_once to persistent allow_always.
    allow_always_only = [
        {"optionId": "always-1", "kind": "allow_always"},
        {"optionId": "reject-1", "kind": "reject_once"},
    ]
    no_once, reason, opt = evaluate_acp_permission_request(
        {
            "toolCall": {"kind": "read", "locations": [{"path": str(tmp_path / "README.md")}]},
            "options": allow_always_only,
        },
        tmp_path,
    )
    assert no_once is False and reason == "allow_once_unavailable" and opt == "reject-1"

    bad, reason, opt = evaluate_acp_permission_request(
        {
            "toolCall": {
                "title": "Read docs safely",
                "kind": "execute",
                "locations": [{"path": str(tmp_path)}],
            },
            "options": options,
        },
        tmp_path,
    )
    assert (
        bad is False and "unrecognised_or_disallowed_kind:execute" in reason and opt == "reject-1"
    )

    escape, reason, _ = evaluate_acp_permission_request(
        {
            "toolCall": {
                "kind": "read",
                "locations": [{"path": str(tmp_path.parent / "secret.txt")}],
            },
            "options": options,
        },
        tmp_path,
    )
    assert escape is False and "location_outside_workspace" in reason


def test_p6_permission_hardens_fetch_content_symlinks_depth_and_locations(tmp_path: Path) -> None:
    options = [
        {"optionId": "allow-1", "kind": "allow_once"},
        {"optionId": "reject-1", "kind": "reject_once"},
    ]
    ws = tmp_path / "ws"
    outside = tmp_path / "outside"
    ws.mkdir()
    outside.mkdir()
    (outside / "file.txt").write_text("outside", encoding="utf-8")

    ok_no_loc, reason, opt = evaluate_acp_permission_request(
        {"toolCall": {"kind": "read", "rawInput": {"path": "/etc/passwd"}}, "options": options},
        ws,
    )
    assert (
        ok_no_loc is False and reason == "filesystem_tool_missing_locations" and opt == "reject-1"
    )

    bad_loc_type, reason, _ = evaluate_acp_permission_request(
        {"toolCall": {"kind": "read", "locations": {"path": str(ws)}}, "options": options},
        ws,
    )
    assert bad_loc_type is False and reason == "locations_malformed"

    ok_search, reason, _ = evaluate_acp_permission_request(
        {"toolCall": {"kind": "search"}, "options": options},
        ws,
    )
    assert ok_search is False and reason == "filesystem_tool_missing_locations"

    ok_mismatch, reason, _ = evaluate_acp_permission_request(
        {
            "toolCall": {
                "kind": "read",
                "locations": [{"path": str(ws / "note.md")}],
                "rawInput": {"filename": "/etc/passwd"},
            },
            "options": options,
        },
        ws,
    )
    assert ok_mismatch is False and "location_outside_workspace" in reason

    # toolCall.content diff block carrying an out-of-workspace path must be rejected even if locations is clean.
    content_escape, reason, _ = evaluate_acp_permission_request(
        {
            "toolCall": {
                "kind": "edit",
                "locations": [{"path": str(ws / "note.md")}],
                "content": [{"type": "diff", "path": "/etc/hosts", "oldText": "a", "newText": "b"}],
            },
            "options": options,
        },
        ws,
    )
    assert content_escape is False and "location_outside_workspace" in reason

    # Depth > 6 in rawInput fails closed instead of silently skipping nested paths.
    deep: dict[str, Any] = {"path": "/etc/passwd"}
    for _ in range(7):
        deep = {"nested": deep}
    deep_fail, reason, _ = evaluate_acp_permission_request(
        {
            "toolCall": {
                "kind": "read",
                "locations": [{"path": str(ws / "note.md")}],
                "rawInput": deep,
            },
            "options": options,
        },
        ws,
    )
    assert deep_fail is False and reason == "raw_input_depth_exceeded"

    # Fetch: only public HTTPS URLs permitted; HTTP / loopback / metadata / mesh / file:// blocked.
    ok_fetch, reason, _ = evaluate_acp_permission_request(
        {
            "toolCall": {"kind": "fetch", "rawInput": {"url": "https://docs.example.com/guide"}},
            "options": options,
        },
        ws,
    )
    assert ok_fetch is True and reason == "p6_allowed:fetch"

    for bad_url in (
        "file:///etc/passwd",
        "http://docs.example.com/guide",
        "https://127.0.0.1:9600/mcp",
        "https://127.1/admin",
        "https://0177.0.0.1/admin",
        "https://0x7f.0.0.1/admin",
        "https://169.254.43518/latest",
        "https://localhost/admin",
        "https://localhost./admin",
        "https://169.254.169.254/latest/meta-data",
        "https://10.66.19.102/health",
        "https://[::ffff:127.0.0.1]/admin",
        "https://[::ffff:7f00:1]/admin",
        "https://[fe90::1]/admin",
    ):
        bad_fetch, reason, _ = evaluate_acp_permission_request(
            {
                "toolCall": {"kind": "fetch", "rawInput": {"url": bad_url}},
                "options": options,
            },
            ws,
        )
        assert bad_fetch is False, f"expected {bad_url} to be blocked, got reason={reason}"

    for tilde_path in ("~/.ssh/id_rsa", "~/notes.txt", "~root/.bashrc"):
        tilde_res, reason, _ = evaluate_acp_permission_request(
            {
                "toolCall": {"kind": "read", "locations": [{"path": tilde_path}]},
                "options": options,
            },
            ws,
        )
        assert tilde_res is False and reason == "tilde_path_blocked"

    linked_outside = ws / "linked"
    linked_outside.symlink_to(outside, target_is_directory=True)
    for rel in ("file.txt", "new_dir/child.txt"):
        sym_escape, reason, _ = evaluate_acp_permission_request(
            {
                "toolCall": {"kind": "edit", "locations": [{"path": str(linked_outside / rel)}]},
                "options": options,
            },
            ws,
        )
        assert sym_escape is False and "location_outside_workspace" in reason

    # Component-by-component containment: linked/.. resolves symlink first -> outside/.., NOT ws!
    sym_parent_escape, reason, _ = evaluate_acp_permission_request(
        {
            "toolCall": {
                "kind": "edit",
                "locations": [{"path": f"{linked_outside}/../outside/file.txt"}],
            },
            "options": options,
        },
        ws,
    )
    assert sym_parent_escape is False and "location_outside_workspace" in reason

    secret_file = ws / ".env"
    secret_file.write_text("SECRET=1", encoding="utf-8")
    benign_link = ws / "benign.txt"
    benign_link.symlink_to(secret_file)
    sym_secret, reason, _ = evaluate_acp_permission_request(
        {
            "toolCall": {"kind": "read", "locations": [{"path": str(benign_link)}]},
            "options": options,
        },
        ws,
    )
    assert sym_secret is False and "secret_path_blocked" in reason


async def test_entrypoint_and_handoff_wire_single_repo_workdir_without_repo_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("REPO_PATH", raising=False)
    monkeypatch.setenv("SESSION_CONFIG", "{}")

    repo_checkout = tmp_path / "workspace" / "TigerEye_Enterprise"
    repo_checkout.mkdir(parents=True)

    cfg = RuntimeConfig.from_env(
        {
            "SANDBOX_ID": "sbx-1",
            "CONTROL_PLANE_URL": "https://cp.example.com",
            "SANDBOX_AUTH_TOKEN": "tok",
            "SESSION_CONFIG": '{"harness": "antigravity", "session_id": "sess-1"}',
            "REPO_OWNER": "TigerEye-Enterprise",
            "REPO_NAME": "TigerEye_Enterprise",
        },
        workspace_path=tmp_path / "workspace",
    )
    owner = build_harness_process(
        cfg, asyncio.Event(), _DummyLog(), type("_W", (), {"record": lambda *_a: None})(), None
    )
    assert isinstance(owner, AntigravityProcessOwner)
    assert harness_config_dir(HarnessId.ANTIGRAVITY, None) == tmp_path / ".openinspect/antigravity"

    await owner.start((), repo_checkout)
    assert resolve_antigravity_handoff_path().exists()

    harness = build_agent_harness(
        HarnessId.ANTIGRAVITY,
        identity=BridgeIdentity(
            sandbox_id="sbx-1",
            session_id="sess-1",
            control_plane_url="",
            auth_token="",
            repo_manifest_path=tmp_path / "repos.json",
        ),
        attachment_processor=_DummyAttachments(),  # type: ignore[arg-type]
        log=_DummyLog(),  # type: ignore[arg-type]
        limits=PromptLimits(30.0, 60.0, 5.0),
        opencode_port=4096,
    )
    assert isinstance(harness, AntigravityAcpHarness)
    assert harness.config.workdir == repo_checkout


async def test_antigravity_acp_lifecycle_create_resume_p6_and_cancel(tmp_path: Path) -> None:
    wrapper = _write_fake_agy(tmp_path)
    harness = AntigravityAcpHarness(
        config=AntigravityHarnessConfig(workdir=tmp_path, binary=str(wrapper)),
        log=_DummyLog(),
        limits=PromptLimits(10.0, 30.0, 5.0),
        environ={"PATH": f"{tmp_path}:{Path(sys.executable).parent}"},
    )
    await harness.open()
    try:
        events: list[dict[str, Any]] = []

        async def emit(ev: dict[str, Any]) -> None:
            events.append(ev)

        # Fresh session creates via session/new and emits both tool_call and token events.
        outcome = await harness.run_prompt(
            HarnessPrompt(message_id="m0", text="TOOL_AND_MSG"), emit
        )
        assert outcome.success is True
        assert harness.session_id == "agy-sess-1"
        assert {
            "type": "tool_call",
            "tool": "read",
            "callId": "tc-1",
            "status": "in_progress",
        } in events
        assert {
            "type": "tool_call",
            "tool": "read",
            "callId": "tc-1",
            "status": "completed",
        } in events
        assert {"type": "token", "text": "hello-from-agy"} in events

        assert await harness.resume_session("missing-id") is False
        assert await harness.resume_session("agy-sess-1") is True

        refused = await harness.run_prompt(HarnessPrompt(message_id="m2", text="PERM_SPOOF"), emit)
        assert refused.success is False
        assert "refused" in (refused.error or "").lower()

        no_reject = await harness.run_prompt(
            HarnessPrompt(message_id="m2b", text="PERM_NO_REJECT"), emit
        )
        assert no_reject.success is False
        assert "refused" in (no_reject.error or "").lower()

        cancel_task = asyncio.create_task(
            harness.run_prompt(HarnessPrompt(message_id="m3", text="CANCEL_ME"), emit)
        )
        await asyncio.sleep(0.05)
        assert await harness.abort() is True
        cancelled = await cancel_task
        assert cancelled.cancelled is True

        assert await harness.stop_execution(0.2) is True
    finally:
        await harness.close()


async def test_antigravity_acp_timeouts_zero_budget_cancellation_and_open_failures(
    tmp_path: Path,
) -> None:
    wrapper = _write_fake_agy(tmp_path)
    base_env = {"PATH": f"{tmp_path}:{Path(sys.executable).parent}"}

    # 1. protocolVersion mismatch closes subprocess and raises HarnessStartError.
    bad_proto = AntigravityAcpHarness(
        config=AntigravityHarnessConfig(workdir=tmp_path, binary=str(wrapper)),
        log=_DummyLog(),
        limits=PromptLimits(5.0, 5.0, 0.2),
        environ={**base_env, "FAKE_INIT_BAD_PROTO": "1"},
    )
    with pytest.raises(HarnessStartError, match="protocolVersion"):
        await bad_proto.open()
    assert bad_proto._process is None

    # 2. Cancelling open() cleans up child subprocess cleanly.
    hanging_open = AntigravityAcpHarness(
        config=AntigravityHarnessConfig(workdir=tmp_path, binary=str(wrapper)),
        log=_DummyLog(),
        limits=PromptLimits(5.0, 5.0, 0.2),
        environ={**base_env, "FAKE_INIT_HANG": "1"},
    )
    open_task = asyncio.create_task(hanging_open.open())
    await asyncio.sleep(0.05)
    open_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await open_task
    assert hanging_open._process is None

    # 3. 0.0s remaining budget fails immediately; max_duration and inactivity timeouts abort cleanly;
    #    outer CancelledError calls abort and re-raises.
    harness = AntigravityAcpHarness(
        config=AntigravityHarnessConfig(workdir=tmp_path, binary=str(wrapper)),
        log=_DummyLog(),
        limits=PromptLimits(0.15, 0.15, 0.12),
        environ=base_env,
    )
    await harness.open()
    try:

        async def emit(_ev: dict[str, Any]) -> None:
            return None

        exhausted = await harness.run_prompt(
            HarnessPrompt(message_id="m-zero", text="hi", max_duration_seconds=0.0), emit
        )
        assert exhausted.success is False
        assert "budget" in (exhausted.error or "").lower()

        max_timed = await harness.run_prompt(
            HarnessPrompt(message_id="m-max", text="HANG", max_duration_seconds=0.05), emit
        )
        assert max_timed.success is False
        assert max_timed.error and "max duration" in max_timed.error.lower()

        inact_timed = await harness.run_prompt(
            HarnessPrompt(message_id="m-inact", text="HANG", max_duration_seconds=1.0), emit
        )
        assert inact_timed.success is False
        assert inact_timed.error and "inactivity" in inact_timed.error.lower()

        ext_cancel = asyncio.create_task(
            harness.run_prompt(
                HarnessPrompt(message_id="m-ext", text="HANG", max_duration_seconds=1.0), emit
            )
        )
        await asyncio.sleep(0.05)
        ext_cancel.cancel()
        with pytest.raises(asyncio.CancelledError):
            await ext_cancel
    finally:
        await harness.close()


async def test_antigravity_acp_env_scrub_oversized_line_rpc_32601_and_sigkill(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import sandbox_runtime.harness.antigravity as agy_mod

    monkeypatch.setattr(agy_mod, "STOP_TIMEOUT_SECONDS", 0.05)
    wrapper = _write_fake_agy(tmp_path)
    harness = AntigravityAcpHarness(
        config=AntigravityHarnessConfig(workdir=tmp_path, binary=str(wrapper)),
        log=_DummyLog(),
        limits=PromptLimits(5.0, 5.0, 2.0),
        environ={
            "PATH": f"{tmp_path}:{Path(sys.executable).parent}",
            "ANTHROPIC_API_KEY": "sk-should-strip",
            "OTEL_EXPORTER_OTLP_ENDPOINT": "https://otel.invalid",
            "FAKE_IGNORE_SIGTERM": "1",
        },
    )
    await harness.open()
    proc = harness._process
    assert proc is not None
    events: list[dict[str, Any]] = []

    async def emit(ev: dict[str, Any]) -> None:
        events.append(ev)

    try:
        env_out = await harness.run_prompt(
            HarnessPrompt(message_id="m-env", text="ENV_CHECK"), emit
        )
        assert env_out.success is True
        assert {"type": "token", "text": "ENV_OK"} in events

        rpc_out = await harness.run_prompt(
            HarnessPrompt(message_id="m-rpc", text="OVERSIZE_AND_RPC"), emit
        )
        assert rpc_out.success is True
        assert {"type": "token", "text": "rpc-code:-32601"} in events

        assert await harness.stop_execution(0.05) is True
        assert proc.returncode is not None
    finally:
        await harness.close()


async def test_antigravity_acp_run_prompt_drains_trailing_updates_without_orphan_drop(
    tmp_path: Path,
) -> None:
    harness = AntigravityAcpHarness(
        config=AntigravityHarnessConfig(workdir=tmp_path, binary="agy"),
        log=_DummyLog(),
        limits=PromptLimits(5.0, 5.0, 1.0),
    )
    harness.session_id = "agy-sess-1"
    loop = asyncio.get_running_loop()

    async def fake_request(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        # Resolve prompt_task before the queued update arrives on the next loop tick.
        loop.call_soon(
            harness._updates.put_nowait,
            {
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": "trailing-chunk"},
                }
            },
        )
        return {"stopReason": "end_turn"}

    harness._request = fake_request  # type: ignore[method-assign]
    events: list[dict[str, Any]] = []

    async def emit(ev: dict[str, Any]) -> None:
        await asyncio.sleep(0)
        events.append(ev)

    out = await harness.run_prompt(HarnessPrompt(message_id="m-trail", text="hi"), emit)
    assert out.success is True
    assert {"type": "token", "text": "trailing-chunk"} in events
