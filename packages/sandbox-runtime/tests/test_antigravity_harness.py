"""Tests for the Antigravity ACP harness (DA4 / DA5 / P6)."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any

import pytest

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
    evaluate_acp_permission_request,
    validate_da5_launch,
)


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
import json, sys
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
        elif text == "CANCEL_ME":
            active = rid
        else:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": params["sessionId"],
                "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "hello-from-agy"}},
            }}) + "\\n")
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"stopReason": "end_turn"}}) + "\\n")
            sys.stdout.flush()
    elif rid == 901 and active is not None:
        pid = active
        active = None
        chosen = (msg.get("result") or {}).get("outcome", {}).get("optionId")
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": pid, "result": {
            "stopReason": "refusal" if chosen == "reject-1" else "end_turn"
        }}) + "\\n")
        sys.stdout.flush()
"""


def test_da5_launch_validation_blocks_non_official_and_skip_permissions() -> None:
    assert validate_da5_launch("/usr/local/bin/agy") == ("/usr/local/bin/agy", "acp", "--stdio")
    with pytest.raises(HarnessStartError, match="non-official"):
        validate_da5_launch("/usr/bin/opencode")
    with pytest.raises(HarnessStartError, match="dangerously-skip-permissions"):
        validate_da5_launch("agy", ("--dangerously-skip-permissions",))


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


def test_p6_permission_requires_fs_locations_and_resolves_symlinks(tmp_path: Path) -> None:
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
                "rawInput": {"path": "/etc/passwd"},
            },
            "options": options,
        },
        ws,
    )
    assert ok_mismatch is False and "location_outside_workspace" in reason

    ok_fetch, reason, _ = evaluate_acp_permission_request(
        {
            "toolCall": {"kind": "fetch", "rawInput": {"url": "https://example.com"}},
            "options": options,
        },
        ws,
    )
    assert ok_fetch is True and reason == "p6_allowed:fetch"

    bad_fetch, reason, _ = evaluate_acp_permission_request(
        {
            "toolCall": {"kind": "fetch", "rawInput": {"url": "file:///etc/passwd"}},
            "options": options,
        },
        ws,
    )
    assert bad_fetch is False and reason == "fetch_local_file_blocked"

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


def test_build_agent_harness_returns_antigravity(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("REPO_PATH", str(tmp_path))
    monkeypatch.setenv("SESSION_CONFIG", "{}")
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


async def test_antigravity_acp_lifecycle_resume_p6_and_cancel(tmp_path: Path) -> None:
    wrapper = tmp_path / "agy"
    wrapper.write_text(f"#!/usr/bin/env python3\n{FAKE_ACP_SERVER}", encoding="utf-8")
    wrapper.chmod(0o755)
    owner = AntigravityProcessOwner(_DummyLog(), config_dir=tmp_path / "cfg")
    await owner.start((), tmp_path)
    assert (tmp_path / "cfg").is_dir()
    assert owner.exit_code() is None

    harness = AntigravityAcpHarness(
        config=AntigravityHarnessConfig(workdir=tmp_path, binary=str(wrapper)),
        log=_DummyLog(),
        limits=PromptLimits(10.0, 30.0, 5.0),
        environ={"PATH": f"{tmp_path}:{Path(sys.executable).parent}"},
    )
    await harness.open()
    try:
        assert await harness.resume_session("missing-id") is False
        assert await harness.resume_session("agy-sess-1") is True
        assert harness.session_id == "agy-sess-1"

        events: list[dict[str, Any]] = []

        async def emit(ev: dict[str, Any]) -> None:
            events.append(ev)

        outcome = await harness.run_prompt(HarnessPrompt(message_id="m1", text="hi"), emit)
        assert outcome.success is True
        assert {"type": "token", "text": "hello-from-agy"} in events
        assert all(ev.get("type") != "execution_complete" for ev in events)

        refused = await harness.run_prompt(HarnessPrompt(message_id="m2", text="PERM_SPOOF"), emit)
        assert refused.success is False
        assert "refused" in (refused.error or "").lower()

        cancel_task = asyncio.create_task(
            harness.run_prompt(HarnessPrompt(message_id="m3", text="CANCEL_ME"), emit)
        )
        await asyncio.sleep(0.05)
        assert await harness.abort() is True
        cancelled = await cancel_task
        assert cancelled.cancelled is True
    finally:
        await harness.close()
