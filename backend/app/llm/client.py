"""Model istemcisinin "sözleşmesi".

Pipeline hangi modelle konuştuğunu bilmez; yalnızca `LLMClient` sözleşmesine uyan bir nesneyle
çalışır. Üç gerçek uygulama vardır: AnthropicClient (gerçek Claude), DemoClient (hazır örnek veri)
ve testlerdeki FakeClient. Bu sayede model değiştirmek veya testte sahte model kullanmak kolaydır.
"""

from dataclasses import dataclass
from typing import Protocol


class LLMRefusal(Exception):
    """Model, güvenlik sınıflandırıcıları nedeniyle isteği yanıtlamadı."""


@dataclass
class LLMResponse:
    """Bir model çağrısının sonucu: cevap metni ve harcanan token sayıları."""

    text: str
    input_tokens: int = 0  # modele gönderilen metnin token sayısı
    output_tokens: int = 0  # modelin yazdığı metnin token sayısı


class LLMClient(Protocol):
    """Protocol: "şu özelliklere sahip her nesne bir LLMClient sayılır" (kalıtım gerekmez)."""

    model: str  # modelin adı (raporlarda ve istatistiklerde görünür)

    def complete(self, system: str, messages: list[dict]) -> LLMResponse:
        # system: modelin rolünü anlatan sabit talimat; messages: konuşma geçmişi
        # ([{"role": "user", "content": "..."}, ...]).
        ...
