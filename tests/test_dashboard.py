from pathlib import Path


def test_dashboard_consumes_top_level_audit_schema_and_escapes_untrusted_fields():
    html = Path("dashboard/index.html").read_text(encoding="utf-8")
    assert 'row.decision' in html
    assert 'row.reason' in html
    assert 'row.risk_score' in html
    assert 'row.trust_score' in html
    assert 'function esc(value)' in html
    assert 'setInterval(refresh,4000)' in html
