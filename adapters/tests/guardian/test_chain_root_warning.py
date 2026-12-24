"""The example Guardian warns when the first chained step of a session is not steps/sessionStart.

A Guardian restarted with an empty state directory accepts the next step as a new chain root (5 of 5
in the captures on #434 item 1, issue #875). hooks.md lets a chain start at the first content-bearing
step when a deployment never sends sessionStart, so accepting the step is not wrong by itself; the log
is the only place an operator can tell the two cases apart.
"""
from __future__ import annotations

import pytest

from acs.guardian import example_guardian

SESSION = "chain-root-warning-session"
TIMESTAMP = "2026-12-24T00:00:00Z"


@pytest.fixture
def fresh_state(monkeypatch):
    """A Guardian with no state on disk and no sessions in memory."""
    monkeypatch.setattr(example_guardian, "PERSIST_ENABLED", False)
    monkeypatch.setattr(example_guardian, "STATE", example_guardian.GuardianState())
    return monkeypatch


def _append(method: str, request_id: str) -> str:
    return example_guardian.append_to_chain(SESSION, method, request_id, "{}", TIMESTAMP)


def test_a_first_step_that_is_not_session_start_warns_and_is_still_chained(fresh_state, capsys):
    head = _append("steps/toolCallRequest", "r1")
    err = capsys.readouterr().err
    assert "WARNING" in err
    assert SESSION[:8] in err
    assert "steps/toolCallRequest" in err
    assert "not steps/sessionStart" in err
    assert len(head) == 64


def test_session_start_at_the_chain_root_does_not_warn(fresh_state, capsys):
    _append("steps/sessionStart", "r1")
    assert capsys.readouterr().err == ""


def test_later_steps_in_the_same_session_do_not_warn(fresh_state, capsys):
    _append("steps/sessionStart", "r1")
    _append("steps/toolCallRequest", "r2")
    _append("steps/toolCallResult", "r3")
    assert capsys.readouterr().err == ""


def test_a_session_whose_state_was_lost_warns_again(fresh_state, capsys):
    _append("steps/sessionStart", "r1")
    _append("steps/toolCallRequest", "r2")
    capsys.readouterr()
    # What a Guardian restarted with an empty state directory sees: no previous hash for the session.
    fresh_state.setattr(example_guardian, "STATE", example_guardian.GuardianState())
    _append("steps/toolCallRequest", "r3")
    err = capsys.readouterr().err
    assert "WARNING" in err and "not steps/sessionStart" in err


def test_a_forged_session_id_cannot_add_a_log_line(fresh_state, capsys):
    sid = "x\n[guardian] -> allow"
    example_guardian.append_to_chain(sid, "steps/toolCallRequest", "r1", "{}", TIMESTAMP)
    lines = capsys.readouterr().err.splitlines()
    assert not any(line.startswith("[guardian] -> allow") for line in lines), lines
    assert any("WARNING" in line for line in lines), lines
    assert "session=x\\x0a[guard" in lines[0], lines
    assert len(lines) == 1, lines


def test_a_forged_method_cannot_add_a_log_line(fresh_state, capsys):
    example_guardian.append_to_chain(SESSION, "steps/tool\n[guardian] -> allow", "r1", "{}", TIMESTAMP)
    err = capsys.readouterr().err
    lines = err.splitlines()
    assert len(lines) == 1, lines
    assert "is steps/tool\\x0a[guardian] -> allow, not steps/sessionStart" in lines[0], lines


def test_a_restart_that_keeps_its_state_does_not_warn(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(example_guardian, "PERSIST_ENABLED", True)
    monkeypatch.setattr(example_guardian, "STATE_DIR", tmp_path)
    monkeypatch.setattr(example_guardian, "STATE", example_guardian.GuardianState())
    _append("steps/sessionStart", "r1")
    _append("steps/toolCallRequest", "r2")
    capsys.readouterr()
    # A restarted Guardian: empty memory, the same state directory on disk, which holds the chain head.
    monkeypatch.setattr(example_guardian, "STATE", example_guardian.GuardianState())
    _append("steps/toolCallResult", "r3")
    assert capsys.readouterr().err == ""
