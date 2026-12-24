"""Gercek Claude baglantisi (Anthropic API)."""

import anthropic

from app.llm.client import LLMRefusal, LLMResponse


class AnthropicClient:
    def __init__(self, api_key: str, model: str, max_tokens: int = 12000):
        self.model = model
        self.max_tokens = max_tokens
        # timeout=180: bir cagri 3 dakikada donmezse vazgec.
        # max_retries=5: SDK'nin ag hatalarinda ve hiz sinirinda (429) otomatik yeniden denemesi.
        # Bu, pipeline'daki "gecersiz ciktiyi duzelttirme" tekrarlarindan (config.max_retries) bagimsizdir.
        self._client = anthropic.Anthropic(api_key=api_key, timeout=180.0, max_retries=5)

    def complete(self, system: str, messages: list[dict]) -> LLMResponse:
        """Modele tek bir istek gonderir ve cevabi LLMResponse olarak dondurur."""
        response = self._client.messages.create(  #istegin gercekten gonderildigi bolum. ucret burada olusur.
            model=self.model,
            max_tokens=self.max_tokens,  # cevabin en fazla uzunlugu
            system=system,  # modelin rolu/kurallari Modelin rolu ve kalici kurallari (prompts.py 19-25)
            messages=messages,  # konusma (kullanici istemi, gerekirse onceki cevap ve duzeltme istegi)
            # Bu islem sablonlu JSON uretimi. Dusunme adimi bazi cagrilarda token sinirini tuketip
            # ciktiyi yarim birakiyordu; kapatmak hem sureyi hem maliyeti dusurur.
            thinking={"type": "disabled"},
            # effort="low": modelin harcayacagi caba duzeyi; dusuk = daha hizli ve ucuz.
            output_config={"effort": "low"},
        )
        # Model, guvenlik nedeniyle cevap vermeyi reddettiyse ozel bir hata firlat (main.py 422'ye cevirir).
        if response.stop_reason == "refusal":
            raise LLMRefusal()
        # Cevap "bloklardan" olusur; yalnizca metin bloklarini birlestir.
        text = "".join(block.text for block in response.content if block.type == "text")
        return LLMResponse(
            text=text,
            input_tokens=response.usage.input_tokens,
            output_tokens=response.usage.output_tokens,
        )
