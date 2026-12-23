"""Testlerin ortak yardimcilari (pytest bu dosyayi otomatik yukler).

Testler gercek modeli CAGIRMAZ: hazir cevap listesi veren `FakeClient` kullanilir. Boylece testler
saniyeler icinde biter, ucretsizdir ve her seferinde ayni sonucu verir.
"""

import json
from pathlib import Path

import pytest

from app.knowledge.base import KnowledgeBase
from app.llm.client import LLMResponse

# Kucuk test CSV'lerinin klasoru (gercek listeler yerine birkac satirlik dosyalar).
FIXTURES = Path(__file__).parent / "fixtures"


class FakeClient:
    """Sahte model: her cagrida siradaki hazir cevabi verir. Hangi cagrida ne istendigini de kaydeder."""

    model = "fake-model"

    def __init__(self, responses: list):
        self.responses = list(responses)  # sirayla verilecek cevaplar (sozluk veya ham metin)
        self.calls: list[list[dict]] = []  # yapilan cagrilarin konusma kayitlari (testlerde incelenir)

    def complete(self, system: str, messages: list[dict]) -> LLMResponse:
        self.calls.append([dict(m) for m in messages])
        # Hazir cevap kalmadiysa pipeline beklenenden fazla cagri yapiyor demektir: testi basarisiz say.
        if not self.responses:
            raise AssertionError("Beklenenden fazla model çağrısı yapıldı")
        payload = self.responses.pop(0)
        # Cevap sozlukse JSON metnine cevir; metinse (or. bozuk cevap simulasyonu) oldugu gibi ver.
        text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
        return LLMResponse(text=text, input_tokens=100, output_tokens=50)


@pytest.fixture
def kb() -> KnowledgeBase:
    """Test bilgi tabani (fixtures/ icindeki minik CWE ve ASVS dosyalari). Testler `kb` parametresiyle alir."""
    return KnowledgeBase.load(FIXTURES)


def profile_system() -> dict:
    """Ornek sistem modeli: Kullanici, React arayuz, Node.js API, PostgreSQL (4 bilesen, 3 veri akisi)."""
    return {
        "components": [
            {"id": "C-01", "name": "Kullanıcı", "type": "actor"},
            {"id": "C-02", "name": "React Arayüz", "type": "frontend"},
            {"id": "C-03", "name": "Node.js API", "type": "api"},
            {"id": "C-04", "name": "PostgreSQL", "type": "database"},
        ],
        "data_flows": [
            {"id": "F-01", "source": "C-01", "target": "C-02", "data": "giriş bilgileri"},
            {"id": "F-02", "source": "C-02", "target": "C-03", "data": "JWT ile profil isteği", "protocol": "HTTPS"},
            {"id": "F-03", "source": "C-03", "target": "C-04", "data": "profil sorgusu"},
        ],
        "trust_boundaries": [{"name": "tarayıcı | sunucu", "component_ids": ["C-02", "C-03"]}],
        "authentication": "JWT",
    }


# Testlerde kullanici girdisi olarak verilen ornek sistem tanimi.
PROFILE_DESCRIPTION = (
    "React arayüzü, Node.js API ve PostgreSQL kullanan bir profil uygulaması. "
    "Kullanıcılar JWT ile giriş yapıyor ve profillerini görüntülüyor."
)
