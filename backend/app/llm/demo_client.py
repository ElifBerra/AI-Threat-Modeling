"""Demo modu için sahte model.

Gerçek Claude'u çağırmadan, hazır örnek verilerle (bir profil uygulaması) çalışır. API anahtarı
veya internet olmadan sunum yapmak ve testlerde pipeline'ı çalıştırmak için kullanılır.
Gerçek istemciyle aynı `complete()` sözleşmesine uyar; pipeline farkı anlamaz.
"""

import json
import re
import time

from app.llm.client import LLMResponse

# Metinde bunlardan hiçbiri geçmiyorsa demo model "konu dışı" der.
SYSTEM_KEYWORDS = (
    "api", "veritaban", "uygulama", "sunucu", "arayüz", "servis", "web", "mobil",
    "backend", "frontend", "kullanıcı", "giriş", "database", "sistem",
)
# Bundan kısa açıklamalar için demo model "eksik bilgi" der ve soru sorar.
MIN_DESCRIPTION_LENGTH = 60

# Demo sisteminin modeli: 5 bileşen, 4 veri akışı, 2 güven sınırı. Format, gerçek modelin
# döndüreceği JSON ile birebir aynıdır (schemas/system_model.py).
DEMO_SYSTEM = {
    "components": [
        {"id": "C-01", "name": "Kullanıcı", "type": "actor", "description": "Uygulamayı tarayıcıdan kullanan kayıtlı kişi"},
        {"id": "C-02", "name": "React Arayüz", "type": "frontend", "description": "Tarayıcıda çalışan tek sayfa uygulaması, JWT'yi saklar"},
        {"id": "C-03", "name": "Node.js API", "type": "api", "description": "Giriş, profil görüntüleme, güncelleme ve fotoğraf yükleme uçları"},
        {"id": "C-04", "name": "PostgreSQL", "type": "database", "description": "Kullanıcı hesapları ve profil bilgileri"},
        {"id": "C-05", "name": "Fotoğraf klasörü", "type": "file_storage", "description": "Sunucudaki profil fotoğrafı klasörü"},
    ],
    "data_flows": [
        {"id": "F-01", "source": "C-01", "target": "C-02", "data": "e-posta, parola ve profil bilgileri", "protocol": None},
        {"id": "F-02", "source": "C-02", "target": "C-03", "data": "giriş isteği, JWT ile profil istekleri, fotoğraf dosyası", "protocol": "HTTPS"},
        {"id": "F-03", "source": "C-03", "target": "C-04", "data": "kullanıcı ve profil sorguları", "protocol": "SQL"},
        {"id": "F-04", "source": "C-03", "target": "C-05", "data": "yüklenen profil fotoğrafları", "protocol": "dosya sistemi"},
    ],
    "trust_boundaries": [
        {"name": "tarayıcı | sunucu", "component_ids": ["C-02", "C-03"]},
        {"name": "uygulama | veri katmanı", "component_ids": ["C-03", "C-04", "C-05"]},
    ],
    "authentication": "E-posta ve parola ile giriş, sunucunun ürettiği JWT",
}


def _threat(component_id, stride, title, description, cwe, likelihood, impact):
    """Hazır tehdit kaydını ThreatDraft şemasının beklediği sözlük biçiminde kurar (okunabilirlik için)."""
    return {
        "component_id": component_id,
        "stride": stride,
        "title": title,
        "description": description,
        "cwe_ids": cwe,
        "likelihood": likelihood,
        "impact": impact,
    }


# 16 hazır tehdit. Sıra önemlidir: DEMO_REQUIREMENTS ve DEMO_TESTS aynı sırada eşleşir
# (n. tehdit -> n. gereksinim -> n. test). test_demo_data_is_consistent bunu doğrular.
DEMO_THREATS = [
    _threat("C-02", ["T", "I"], "Profil alanlarında depolanmış XSS",
            "Kullanıcının profil adına yazdığı içerik arayüzde kaçışlanmadan gösterilirse, profili görüntüleyen diğer kullanıcıların tarayıcısında betik çalışabilir.",
            ["CWE-79"], "medium", "high"),
    _threat("C-02", ["S", "E"], "JWT'nin tarayıcı depolamasından çalınması",
            "Token yerel depolamada tutulduğu için arayüzde çalışan kötü amaçlı bir betik token'ı okuyup kullanıcının yerine istek gönderebilir.",
            ["CWE-922"], "medium", "high"),
    _threat("C-03", ["I", "E"], "Başkasının profiline erişim (IDOR)",
            "Profil ucu istekteki kullanıcı kimliğine güvenip kaydın sahibini kontrol etmezse, oturum açmış bir kullanıcı başka kullanıcıların profilini okuyabilir veya değiştirebilir.",
            ["CWE-639"], "high", "high"),
    _threat("C-03", ["S"], "Girişte kaba kuvvet ve parola deneme",
            "Giriş ucunda deneme sınırı yoksa saldırgan sızdırılmış parola listeleriyle hesaplara erişmeyi deneyebilir.",
            ["CWE-307"], "high", "medium"),
    _threat("C-03", ["S", "E"], "JWT imza doğrulamasının zayıf olması",
            "API token imzasını ve algoritmasını sıkı doğrulamazsa değiştirilmiş veya imzasız token ile başka bir kullanıcı gibi davranılabilir.",
            ["CWE-347"], "low", "high"),
    _threat("C-03", ["T", "E"], "Profil güncellemede toplu atama ile rol değiştirme",
            "Profil güncelleme ucu gövdedeki tüm alanları modele yazarsa kullanıcı rol gibi korunması gereken alanları değiştirebilir.",
            ["CWE-915"], "medium", "high"),
    _threat("C-03", ["R"], "Güvenlik olaylarının kayıt altına alınmaması",
            "Başarısız girişler, profil değişiklikleri ve yetki hataları kaydedilmezse kötüye kullanım sonradan tespit edilemez ve kullanıcı yaptığı işlemi inkâr edebilir.",
            ["CWE-778"], "medium", "medium"),
    _threat("C-03", ["D"], "Hız sınırı olmayan uçlarla hizmetin yavaşlatılması",
            "Giriş ve fotoğraf yükleme uçlarına çok sayıda istek gönderilerek sunucu kaynakları tüketilebilir.",
            ["CWE-770"], "medium", "medium"),
    _threat("C-03", ["I"], "Hata mesajlarında iç bilgi ifşası",
            "Ayrıntılı hata mesajları veritabanı yapısı, dosya yolları veya kütüphane sürümleri gibi iç bilgileri istemciye gösterebilir.",
            ["CWE-209"], "medium", "low"),
    _threat("C-04", ["T", "I"], "SQL injection ile veri okunması veya değiştirilmesi",
            "API sorguları kullanıcı girdisini parametresiz birleştirirse saldırgan veritabanındaki kayıtları okuyabilir veya değiştirebilir.",
            ["CWE-89"], "low", "high"),
    _threat("C-04", ["I"], "Parolaların zayıf özetle saklanması",
            "Parolalar yavaş ve tuzlu bir algoritma yerine hızlı bir özetle saklanırsa veritabanı sızıntısında parolalar kolayca kırılabilir.",
            ["CWE-916"], "low", "high"),
    _threat("C-04", ["R"], "Veritabanı değişikliklerinin denetim kaydının olmaması",
            "Profil kayıtlarındaki değişikliklerin kim tarafından ve ne zaman yapıldığı tutulmazsa yetkisiz değişiklikler izlenemez.",
            ["CWE-778"], "low", "medium"),
    _threat("C-04", ["D"], "Ağır sorgularla bağlantı havuzunun tükenmesi",
            "Sınırsız sayfalama veya arama sorguları veritabanı bağlantılarını uzun süre meşgul ederek diğer kullanıcıların isteklerini engelleyebilir.",
            ["CWE-400"], "low", "medium"),
    _threat("C-05", ["T", "D"], "Fotoğraf yüklemede tür ve boyut kontrolünün eksik olması",
            "Yüklenen dosyanın türü ve boyutu sunucuda doğrulanmazsa çalıştırılabilir dosyalar veya çok büyük dosyalar klasöre yazılabilir.",
            ["CWE-434", "CWE-400"], "medium", "high"),
    _threat("C-05", ["I"], "Fotoğraflara doğrudan ve yetkisiz erişim",
            "Klasör tahmin edilebilir yollarla doğrudan sunulursa gizli kalması gereken fotoğraflara oturum açmadan erişilebilir.",
            ["CWE-552"], "medium", "low"),
    _threat("C-05", ["R"], "Dosya işlemlerinin kaydedilmemesi",
            "Fotoğraf yükleme, değiştirme ve silme işlemleri kaydedilmezse kötü amaçlı dosyanın kim tarafından yüklendiği bulunamaz.",
            ["CWE-778"], "low", "medium"),
]

# Kullanıcı (C-01) için "uygulanamaz" diyen hazır gerekçeler (kural tabanı S ve R ister).
DEMO_NOT_APPLICABLE = [
    {"component_id": "C-01", "stride": "S", "reason": "Kullanıcının kimliğine bürünme tehditleri giriş ucunda (C-03) ele alındı."},
    {"component_id": "C-01", "stride": "R", "reason": "İnkâr riski API kayıtları (C-03) üzerinden ele alındı."},
]

# Hazır gereksinimler: (metin, ASVS maddesi veya None). n. tehdidin gereksinimi n. sıradadır.
DEMO_REQUIREMENTS = [
    ("Kullanıcı tarafından girilen tüm profil alanları arayüzde bağlama uygun şekilde kaçışlanarak gösterilmelidir.", None),
    ("Oturum token'ı JavaScript ile okunamayan bir konumda saklanmalı ve kısa ömürlü olmalıdır.", None),
    ("Her profil isteğinde kaydın sahibinin token'daki kullanıcıyla aynı olduğu sunucuda kontrol edilmelidir.", "8.2.2"),
    ("Giriş ucunda hesap ve IP başına başarısız deneme sayısı sınırlandırılmalıdır.", "6.3.1"),
    ("API yalnızca beklenen imza algoritmasıyla imzalanmış ve süresi dolmamış JWT'leri kabul etmelidir.", None),
    ("Profil güncelleme ucu yalnızca izin verilen alanları değiştirmeli, rol gibi alanları yok saymalıdır.", None),
    ("Başarısız girişler, yetki hataları ve profil değişiklikleri kullanıcı kimliği ve zaman bilgisiyle kaydedilmelidir.", None),
    ("Giriş ve yükleme uçlarında kullanıcı başına istek hızı sınırlandırılmalıdır.", None),
    ("İstemciye dönen hata mesajları genel olmalı, ayrıntılar yalnızca sunucu kayıtlarında tutulmalıdır.", None),
    ("Tüm veritabanı sorguları parametreli sorgu veya ORM ile oluşturulmalıdır.", None),
    ("Parolalar tuzlu ve yavaş bir parola özetleme algoritmasıyla saklanmalıdır.", None),
    ("Profil kayıtlarındaki değişiklikler değiştiren kullanıcı ve zaman bilgisiyle denetim kaydına yazılmalıdır.", None),
    ("Listeleme ve arama sorgularında sayfa boyutu ve sorgu süresi sınırlandırılmalıdır.", None),
    ("Yüklenen dosyaların türü içerikten doğrulanmalı ve dosya boyutu sınırlandırılmalıdır.", None),
    ("Profil fotoğrafları tahmin edilemeyen adlarla saklanmalı ve erişim yetkisi kontrol edilerek sunulmalıdır.", None),
    ("Dosya yükleme, değiştirme ve silme işlemleri kullanıcı kimliğiyle kaydedilmelidir.", None),
]

# Hazır test senaryoları: (başlık, given, when, then). n. gereksinimin testi n. sıradadır.
DEMO_TESTS = [
    ("Profil adındaki betik çalışmaz", ["Test kullanıcısı oturum açmış"], ["Profil adına HTML etiketi içeren bir metin kaydedilir", "Profil başka bir kullanıcıyla görüntülenir"], ["Metin düz yazı olarak gösterilir", "Tarayıcıda betik çalışmaz"]),
    ("Token betik ile okunamaz", ["Kullanıcı oturum açmış"], ["Tarayıcı geliştirici konsolundan depolama alanları incelenir"], ["Oturum token'ı JavaScript ile erişilebilen alanlarda bulunmaz"]),
    ("Başka kullanıcının profili okunamaz", ["A ve B kullanıcıları kayıtlı", "A oturum açmış"], ["A, B'nin profil kimliğiyle profil isteği gönderir"], ["Sunucu 403 veya 404 döner", "Cevapta B'nin verisi yer almaz"]),
    ("Tekrarlanan başarısız girişler sınırlanır", ["Test hesabı mevcut"], ["Kısa sürede art arda yanlış parolayla giriş denenir"], ["Belirlenen eşikten sonra istekler reddedilir veya geciktirilir", "Olay kaydedilir"]),
    ("Değiştirilmiş token reddedilir", ["Geçerli bir JWT alınmış"], ["Token'ın içeriği değiştirilip imzası güncellenmeden istek gönderilir", "İmza algoritması 'none' olarak işaretlenmiş bir token gönderilir"], ["Her iki istek de 401 ile reddedilir"]),
    ("Profil güncellemeyle rol değiştirilemez", ["Normal kullanıcı oturum açmış"], ["Profil güncelleme isteğine rol alanı eklenir"], ["Kullanıcının rolü değişmez", "İstek yalnızca izin verilen alanları günceller"]),
    ("Güvenlik olayları kaydedilir", ["Kayıt sistemi etkin"], ["Başarısız bir giriş yapılır", "Yetkisiz bir profil isteği gönderilir"], ["Her iki olay kullanıcı kimliği, zaman ve sonuçla kayıtlarda görünür"]),
    ("Yoğun istekler sınırlanır", ["Hız sınırı yapılandırılmış"], ["Bir kullanıcı adına kısa sürede çok sayıda istek gönderilir"], ["Sınır aşıldığında 429 döner", "Diğer kullanıcıların istekleri etkilenmez"]),
    ("Hata mesajı iç bilgi içermez", ["Uygulama üretim ayarlarıyla çalışıyor"], ["Geçersiz biçimde bir istek gönderilir"], ["Cevap genel bir hata mesajı içerir", "Yığın izi, sorgu veya dosya yolu gösterilmez"]),
    ("Sorgu girdisi SQL olarak yorumlanmaz", ["Test veritabanı hazır"], ["Arama ve profil alanlarına SQL özel karakterleri içeren metinler gönderilir"], ["Metinler veri olarak işlenir", "Sorgu hatası veya fazladan kayıt dönmez"]),
    ("Parolalar güçlü özetle saklanır", ["Test hesabı oluşturulmuş"], ["Veritabanındaki parola alanı incelenir"], ["Parola açık metin veya hızlı özet olarak değil, tuzlu yavaş özet olarak saklanır"]),
    ("Profil değişikliği denetim kaydına yazılır", ["Kullanıcı oturum açmış"], ["Kullanıcı profil bilgisini günceller"], ["Denetim kaydında değişikliği yapan kullanıcı, zaman ve değişen alan bulunur"]),
    ("Büyük sorgular sınırlanır", ["Veritabanında çok sayıda kayıt var"], ["Çok büyük sayfa boyutuyla listeleme isteği gönderilir"], ["Sunucu en fazla izin verilen sayıda kayıt döner", "Sorgu belirlenen sürede tamamlanır"]),
    ("Uygunsuz dosya yüklenemez", ["Kullanıcı oturum açmış"], ["Uzantısı resim olan ama içeriği resim olmayan bir dosya yüklenir", "Sınırdan büyük bir resim yüklenir"], ["Her iki yükleme de reddedilir", "Dosya klasöre yazılmaz"]),
    ("Fotoğraflara yetkisiz erişilemez", ["Bir kullanıcının profil fotoğrafı yüklü"], ["Oturum açmadan fotoğrafın adresine istek gönderilir"], ["Erişim reddedilir veya dosya adı tahmin edilemez"]),
    ("Dosya işlemleri kaydedilir", ["Kullanıcı oturum açmış"], ["Kullanıcı fotoğraf yükler ve ardından siler"], ["Her iki işlem kullanıcı kimliği ve zamanla kayıtlarda görünür"]),
]


def _description_from(prompt: str) -> str:
    """İlk aşama isteminden kullanıcının sistem tanımını çıkarır (istemde üç tırnak işaretiyle çevrili metin)."""
    match = re.search(r'"""\n(.*?)\n"""', prompt, re.DOTALL)
    return match.group(1) if match else ""


def _extraction(prompt: str) -> dict:
    """Aşama 1 cevabı: metne bakıp off_topic, needs_info veya ok (hazır sistem modeli) döndürür."""
    description = _description_from(prompt)
    lowered = description.lower()
    # Hiçbir sistem anahtar kelimesi yoksa konu dışı say.
    if not any(word in lowered for word in SYSTEM_KEYWORDS):
        return {"status": "off_topic", "questions": [], "system": None}
    # Çok kısaysa eksik bilgi say ve üç hazır soru sor.
    if len(description) < MIN_DESCRIPTION_LENGTH:
        return {
            "status": "needs_info",
            "questions": [
                "Sistem hangi bileşenlerden oluşuyor (arayüz, API, veritabanı, dış servisler)?",
                "Kullanıcılar sisteme nasıl giriş yapıyor?",
                "Hangi veriler nerede saklanıyor?",
            ],
            "system": None,
        }
    return {"status": "ok", "questions": [], "system": DEMO_SYSTEM}


def _requirements() -> dict:
    """Aşama 3 cevabı: her hazır tehdit için bir gereksinim (n. gereksinim -> T-n)."""
    return {
        "requirements": [
            {"threat_id": f"T-{index:02d}", "asvs_id": asvs, "text": text}
            for index, (text, asvs) in enumerate(DEMO_REQUIREMENTS, start=1)
        ]
    }


def _tests() -> dict:
    """Aşama 4 cevabı: her hazır gereksinim için bir Gherkin test senaryosu (n. test -> G-n)."""
    cases = []
    for index, (title, given, when, then) in enumerate(DEMO_TESTS, start=1):
        cases.append(
            {
                "requirement_id": f"G-{index:02d}",
                "title": title,
                "objective": DEMO_REQUIREMENTS[index - 1][0],
                "given": given,
                "when": when,
                "then": then,
                "risk_checked": DEMO_THREATS[index - 1]["title"],
            }
        )
    return {"test_cases": cases}


class DemoClient:
    model = "demo"

    def __init__(self, delay_seconds: float = 0.4):
        # Gerçek modelin bekleme hissini vermek için her çağrıda kısa bir gecikme (testlerde 0).
        self.delay_seconds = delay_seconds

    def complete(self, system: str, messages: list[dict]) -> LLMResponse:
        """İstemin ilk cümlesine bakarak hangi aşamanın istendiğini anlar ve hazır cevabı döndürür."""
        time.sleep(self.delay_seconds)
        prompt = messages[0]["content"]
        if prompt.startswith("Aşağıdaki yazılım sistemi tanımını"):
            # Aşama 1: sistem modeli çıkarımı
            payload = _extraction(prompt)
        elif prompt.startswith("Aşağıdaki sistem modeli için"):
            # Aşama 2: tehditler. Büyük sistemlerde istem parçalıdır; yalnızca istemdeki
            # bileşen kimliklerine ("- C-03 / S" satırları) ait tehditleri döndür.
            components = set(re.findall(r"^- (C-\d+) / ", prompt, re.M))
            payload = {
                "threats": [t for t in DEMO_THREATS if t["component_id"] in components],
                "not_applicable": [n for n in DEMO_NOT_APPLICABLE if n["component_id"] in components],
            }
        elif prompt.startswith("Daha önce bu sistem için"):
            # Eksik çiftler için ikinci geçiş: demo verisi her çifti zaten karşıladığı için boş döner.
            payload = {"threats": [], "not_applicable": []}
        elif prompt.startswith("Aşağıdaki tehditlerin"):
            # Aşama 3: gereksinimler. İstemdeki tehdit kimliklerine ("id": "T-03") ait olanları döndür.
            threat_ids = set(re.findall(r'"id":\s*"(T-\d+)"', prompt))
            payload = {"requirements": [r for r in _requirements()["requirements"] if r["threat_id"] in threat_ids]}
        else:
            # Aşama 4: testler. İstemdeki gereksinim kimliklerini al. "Kurallar:" öncesine bakılır,
            # çünkü kuralların altındaki çıktı örneği de "G-01" içerir ve yanlış eşleşme yaratırdı.
            requirement_ids = set(re.findall(r'"requirement_id":\s*"(G-\d+)"', prompt.split("Kurallar:")[0]))
            payload = {"test_cases": [t for t in _tests()["test_cases"] if t["requirement_id"] in requirement_ids]}
        return LLMResponse(text=json.dumps(payload, ensure_ascii=False))
