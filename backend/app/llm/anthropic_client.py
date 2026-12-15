"""Gerçek Claude bağlantısı (Anthropic API)."""

import anthropic

from app.llm.client import LLMRefusal, LLMResponse


class AnthropicClient:
    def __init__(self, api_key: str, model: str, max_tokens: int = 12000):
        self.model = model
        self.max_tokens = max_tokens
        # timeout=180: bir çağrı 3 dakikada dönmezse vazgeç.
        # max_retries=5: SDK'nın ağ hatalarında ve hız sınırında (429) otomatik yeniden denemesi.
        # Bu, pipeline'daki "geçersiz çıktıyı düzelttirme" tekrarlarından (config.max_retries) bağımsızdır.
        self._client = anthropic.Anthropic(api_key=api_key, timeout=180.0, max_retries=5)

    def complete(self, system: str, messages: list[dict]) -> LLMResponse:
        """Modele tek bir istek gönderir ve cevabı LLMResponse olarak döndürür."""
        response = self._client.messages.create(
            model=self.model,
            max_tokens=self.max_tokens,  # cevabın en fazla uzunluğu
            system=system,  # modelin rolü/kuralları
            messages=messages,  # konuşma (kullanıcı istemi, gerekirse önceki cevap ve düzeltme isteği)
            # Bu işlem şablonlu JSON üretimi. Düşünme adımı bazı çağrılarda token sınırını tüketip
            # çıktıyı yarım bırakıyordu; kapatmak hem süreyi hem maliyeti düşürür.
            thinking={"type": "disabled"},
            # effort="low": modelin harcayacağı çaba düzeyi; düşük = daha hızlı ve ucuz.
            output_config={"effort": "low"},
        )
        # Model, güvenlik nedeniyle cevap vermeyi reddettiyse özel bir hata fırlat (main.py 422'ye çevirir).
        if response.stop_reason == "refusal":
            raise LLMRefusal()
        # Cevap "bloklardan" oluşur; yalnızca metin bloklarını birleştir.
        text = "".join(block.text for block in response.content if block.type == "text")
        return LLMResponse(
            text=text,
            input_tokens=response.usage.input_tokens,
            output_tokens=response.usage.output_tokens,
        )
