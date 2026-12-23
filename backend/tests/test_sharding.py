"""Buyuk sistemlerde isin parcalara bolunmesinin (pipeline/runner.py) testleri."""

from app.pipeline.runner import _balanced, _pair_shards
from app.schemas import Stride


def test_small_lists_are_not_split():
    """Esik (12) ve altindaki listeler tek parca kalmali (kucuk sistemler tek model cagrisiyla islenir)."""
    assert _balanced(list(range(12)), 10, 12) == [list(range(12))]


def test_large_lists_are_split_evenly_and_keep_order():
    """37 kayit 4 dengeli parcaya (10, 9, 9, 9) bolunmeli ve sira bozulmamali."""
    shards = _balanced(list(range(37)), 10, 12)
    assert [len(s) for s in shards] == [10, 9, 9, 9]
    assert [x for s in shards for x in s] == list(range(37))


def test_pair_shards_keep_components_together():
    """Tehdit ciftleri bolunurken bir bilesenin ciftleri iki parcaya yayilmamali."""
    pairs = [(f"C-{c:02d}", s) for c in range(1, 10) for s in list(Stride)[:5]]
    shards = _pair_shards(pairs)
    assert len(shards) > 1
    assert [p for s in shards for p in s] == pairs  # hicbir cift kaybolmamali, sira korunmali
    owners = [{cid for cid, _ in s} for s in shards]
    # Hicbir bilesen birden fazla parcada gorunmemeli.
    assert all(a.isdisjoint(b) for i, a in enumerate(owners) for b in owners[i + 1 :])


def test_small_pair_lists_are_not_split():
    """Cift sayisi esigin (20) altindaysa tek parca kalmali."""
    pairs = [("C-01", s) for s in Stride]
    assert _pair_shards(pairs) == [pairs]
