"""Unit tests for CISO & Boardroom 100-Domain Network Security Executive Scorecard."""
from __future__ import annotations

from app.p4.fw_executive_boardroom_scorecard import (
    generate_executive_boardroom_scorecard,
    render_boardroom_scorecard_markdown,
)


def test_executive_boardroom_scorecard_100_domains():
    res = generate_executive_boardroom_scorecard("telnet enable\nno-auth\n")
    assert res["domains_evaluated"] == 100
    assert res["categories_count"] == 8
    assert len(res["top_5_executive_priorities"]) == 5
    md = render_boardroom_scorecard_markdown(res)
    assert "Executive Risk Category Rollup" in md
    assert "Top 5 Boardroom Remediation Priorities" in md
