"""Unit tests for Firewall Zone & East-West Attack-Path Graph Analyzer."""
from __future__ import annotations

from app.p4.fw_attack_path_lateral_analyzer import (
    analyze_attack_paths,
    render_attack_path_markdown,
)


def test_attack_path_analyzer_detects_pivot_and_isolated():
    res = analyze_attack_paths(
        rules=[
            {"src_zone": "untrust", "dst_zone": "dmz", "port": "443", "action": "allow", "logged": True},
            {"src_zone": "dmz", "dst_zone": "app-tier", "port": "8080", "action": "allow", "logged": True},
            {"src_zone": "app-tier", "dst_zone": "tier0-ad", "port": "445", "action": "allow", "logged": False},
        ]
    )
    assert res["crown_jewels_isolated"] is False
    assert res["attack_paths_found"] == 2
    assert res["shortest_hop_count"] == 2
    assert "graph LR" in res["mermaid_diagram"]
    assert "tier0-ad" in render_attack_path_markdown(res)

    isolated = analyze_attack_paths(
        rules=[
            {"src_zone": "untrust", "dst_zone": "dmz", "port": "443", "action": "allow", "logged": True},
            {"src_zone": "dmz", "dst_zone": "tier0-ad", "port": "445", "action": "deny", "logged": True},
        ]
    )
    assert isolated["crown_jewels_isolated"] is True
    assert isolated["lateral_risk_score"] == 0
