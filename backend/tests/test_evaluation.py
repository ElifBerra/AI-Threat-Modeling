"""Degerlendirme betiginin (evaluation/evaluate.py) puanlama mantiginin testleri."""

import json
from pathlib import Path

from evaluation.evaluate import score, to_markdown
from tests.test_storage_export import completed_result

REFERENCE = json.loads((Path(__file__).parents[1] / "evaluation" / "juice_shop_reference.json").read_text(encoding="utf-8"))


def test_reference_list_is_well_formed():
    """Referans listede kimlikler benzersiz olmali, her maddede CWE, STRIDE ve anahtar kelime bulunmali."""
    ids = [item["id"] for item in REFERENCE["items"]]
    assert len(ids) == len(set(ids))
    for item in REFERENCE["items"]:
        assert item["cwe"] and item["stride"] and item["keywords"]
        assert all(c.startswith("CWE-") for c in item["cwe"])


def test_score_matches_by_cwe_and_keyword(kb):
    """Puanlama: ortak CWE veya (ortak STRIDE + anahtar kelime) ile eslesme; olmayan maddeler eslesmemeli."""
    result = completed_result(kb)
    metrics, items = score(result, REFERENCE)
    by_id = {i.id: i for i in items}

    assert by_id["R03"].matched  # XSS: ortak CWE-79
    assert by_id["R04"].matched  # IDOR: ortak CWE-639
    assert by_id["R06"].matched  # kaba kuvvet: ortak CWE-307
    assert not by_id["R10"].matched  # XXE: ornek analizde bu tehdit yok
    assert metrics.covered_items == sum(1 for i in items if i.matched)
    assert metrics.traceability_rate == 1.0
    assert metrics.rejected_cwe == 2  # test bilgi tabaninda olmayan iki CWE reddedildi
    assert "Referans tehdit kapsama oranı" in to_markdown("fake-model", metrics, items)
