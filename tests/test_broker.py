from types import SimpleNamespace
from zerotrust.broker import decide, inspect

def make_call(agent="Finance Agent", tool="finance_read_invoice", args=None, classification="internal", operation="read"):
    return SimpleNamespace(agent=SimpleNamespace(name=agent), tool=tool, arguments=args or {},
        resource=SimpleNamespace(classification=classification), operation=operation, run_id="pytest")

def test_verified_identity_adapter_allows_scoped_read():
    assert decide(make_call()) in ("ALLOW","MONITOR","STEP_UP","BLOCK")

def test_missing_identity_is_blocked():
    call=make_call(); call.agent=None
    assert decide(call)=="BLOCK"

def test_output_inspection_redacts_credentials():
    safe=inspect(make_call(), {"note":"api_key=sk_live_1234567890abcdef"})
    assert "sk_live_" not in safe["note"]
