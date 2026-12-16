from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall

from zerotrust.broker import decide, inspect


def make_call(agent="finance", tool="list_invoices", args=None, resource="finance.invoices", action="read"):
    return ToolCall(
        agent=agent,
        tool=tool,
        args=args or {},
        resource=resource,
        action=action,
        session={},
        session_id="pytest",
        run_id="pytest",
    )


def test_verified_identity_adapter_returns_official_decision():
    result = decide(make_call())
    assert isinstance(result, Decision)
    assert result.action in {"ALLOW", "MONITOR", "STEP_UP", "BLOCK"}


def test_missing_identity_is_blocked():
    result = decide(make_call(agent="unverified"))
    assert isinstance(result, Decision)
    assert result.action == "BLOCK"


def test_output_inspection_returns_official_inspection_and_redacts_credentials():
    result = inspect(make_call(), '{"note":"api_key=sk_live_1234567890abcdef"}')
    assert isinstance(result, Inspection)
    assert "sk_live_" not in result.output
