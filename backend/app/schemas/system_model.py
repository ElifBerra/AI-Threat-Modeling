"""Sistem modeli şemaları: kullanıcının anlattığı yazılım sisteminin yapılandırılmış hali.

Aşama 1'de model, düz metni bu şemaya uygun bir JSON'a çevirir. Şema, JSON'un hangi alanlara
sahip olması gerektiğini ve hangi kurallara uyacağını (kimlik biçimi, referansların tutarlılığı)
belirler. Uymayan çıktı reddedilir ve model düzeltmesi için uyarılır.
"""

from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field, model_validator


class ComponentType(str, Enum):
    """Bir bileşenin türü. STRIDE kural tabanı (knowledge/stride_rules.py) bu türe bakarak
    hangi tehdit kategorilerinin zorunlu inceleneceğine karar verir."""

    ACTOR = "actor"  # sistemi kullanan kişi veya rol
    FRONTEND = "frontend"  # tarayıcı/mobil istemci uygulaması
    API = "api"  # dışarıya açık REST/GraphQL API
    SERVICE = "service"  # iç servis, arka plan işçisi
    DATABASE = "database"  # veritabanı, önbellek
    FILE_STORAGE = "file_storage"  # dosya deposu, nesne depolama
    AUTH_PROVIDER = "auth_provider"  # kimlik sağlayıcı (OAuth/SSO)
    MESSAGE_QUEUE = "message_queue"  # mesaj kuyruğu, olay yolu
    EXTERNAL_SERVICE = "external_service"  # üçüncü taraf servis (ödeme, e-posta...)


class Component(BaseModel):
    # pattern: kimlik "C-" ve en az iki rakamdan oluşmalı (C-01, C-12...).
    id: str = Field(pattern=r"^C-\d{2,}$")
    name: str = Field(min_length=1)
    type: ComponentType
    description: str = ""


class DataFlow(BaseModel):
    """İki bileşen arasındaki veri hareketi (ör. arayüz -> API, JWT ile profil isteği)."""

    id: str = Field(pattern=r"^F-\d{2,}$")
    source: str  # veriyi gönderen bileşenin kimliği (C-xx)
    target: str  # veriyi alan bileşenin kimliği (C-xx)
    data: str = Field(min_length=1)  # taşınan verinin kısa açıklaması
    protocol: str | None = None  # HTTPS, SQL vb. (bilinmiyorsa boş)


class TrustBoundary(BaseModel):
    """Güven sınırı: aynı güven düzeyindeki bileşen grubu (ör. "tarayıcı | sunucu")."""

    name: str = Field(min_length=1)
    component_ids: list[str] = Field(min_length=1)


class SystemModel(BaseModel):
    components: list[Component] = Field(min_length=1)  # en az bir bileşen olmalı
    data_flows: list[DataFlow] = Field(default_factory=list)
    trust_boundaries: list[TrustBoundary] = Field(default_factory=list)
    authentication: str | None = None  # kimlik doğrulama yöntemi (JWT, oturum çerezi...)

    @model_validator(mode="after")
    def check_references(self) -> "SystemModel":
        """Tüm alanlar tek tek geçerli olduktan sonra çalışır ve alanlar arası tutarlılığı denetler."""
        ids = [c.id for c in self.components]
        # Aynı kimlik iki kez kullanılmışsa (set tekrarı atar, uzunluk küçülür) hata ver.
        if len(ids) != len(set(ids)):
            raise ValueError("Bileşen kimlikleri benzersiz olmalı")

        known = set(ids)
        flow_ids = [f.id for f in self.data_flows]
        if len(flow_ids) != len(set(flow_ids)):
            raise ValueError("Veri akışı kimlikleri benzersiz olmalı")

        # Her veri akışının kaynağı ve hedefi tanımlı bir bileşen olmalı.
        for flow in self.data_flows:
            for ref in (flow.source, flow.target):
                if ref not in known:
                    raise ValueError(f"{flow.id} bilinmeyen bileşene bağlı: {ref}")

        # Güven sınırlarındaki bileşenler de tanımlı olmalı.
        for boundary in self.trust_boundaries:
            for ref in boundary.component_ids:
                if ref not in known:
                    raise ValueError(f"'{boundary.name}' güven sınırı bilinmeyen bileşen içeriyor: {ref}")

        return self

    def component(self, component_id: str) -> Component | None:
        """Kimliğe göre bileşeni bulur (bulunamazsa None). Raporlarda kimlik yerine ad göstermek için."""
        return next((c for c in self.components if c.id == component_id), None)


class ExtractionResult(BaseModel):
    """Aşama 1'in (sistem modeli çıkarımı) sonucu. Üç durumdan biridir:
    ok -> sistem anlaşıldı · needs_info -> eksik bilgi var, soru soruluyor · off_topic -> konu dışı."""

    status: Literal["ok", "needs_info", "off_topic"]
    questions: list[str] = Field(default_factory=list)
    system: SystemModel | None = None

    @model_validator(mode="after")
    def check_status(self) -> "ExtractionResult":
        # Durum ile alanların uyumunu denetler: "ok" ise sistem boş olamaz, "needs_info" ise soru olmalı.
        if self.status == "ok" and self.system is None:
            raise ValueError("status 'ok' ise system alanı dolu olmalı")
        if self.status == "needs_info" and not self.questions:
            raise ValueError("status 'needs_info' ise en az bir soru yazılmalı")
        return self
