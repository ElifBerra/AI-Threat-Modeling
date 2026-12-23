"""Model istemcisinin "sozlesmesi".

Pipeline hangi modelle konustugunu bilmez; yalnizca `LLMClient` sozlesmesine uyan bir nesneyle
calisir. Uc gercek uygulama vardir: AnthropicClient (gercek Claude), DemoClient (hazir ornek veri)
ve testlerdeki FakeClient. Bu sayede model degistirmek veya testte sahte model kullanmak kolaydir.
"""

from dataclasses import dataclass
from typing import Protocol


class LLMRefusal(Exception):
    """Model, guvenlik siniflandiricilari nedeniyle istegi yanitlamadi."""


@dataclass
class LLMResponse:
    """Bir model cagrisinin sonucu: cevap metni ve harcanan token sayilari."""

    text: str
    input_tokens: int = 0  # modele gonderilen metnin token sayisi
    output_tokens: int = 0  # modelin yazdigi metnin token sayisi


class LLMClient(Protocol):
    """Protocol: "su ozelliklere sahip her nesne bir LLMClient sayilir" (kalitim gerekmez)."""

    model: str  # modelin adi (raporlarda ve istatistiklerde gorunur)

    def complete(self, system: str, messages: list[dict]) -> LLMResponse:
        # system: modelin rolunu anlatan sabit talimat; messages: konusma gecmisi
        # ([{"role": "user", "content": "..."}, ...]).
        ...
