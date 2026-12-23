// Ekranda gorunen Turkce karsiliklar bu dosyada toplanir.
// Backend Ingilizce kodlar (S, high, database gibi) dondurur, burada etikete cevrilir.

// STRIDE: alti tehdit kategorisinin bas harfleri.
export const STRIDE = {
  S: 'Kimlik sahteciliği',
  T: 'Kurcalama',
  R: 'İnkâr',
  I: 'Bilgi ifşası',
  D: 'Hizmet engelleme',
  E: 'Yetki yükseltme',
}

// Risk seviyeleri.
export const RISK = {
  critical: 'Kritik',
  high: 'Yüksek',
  medium: 'Orta',
  low: 'Düşük',
}

// Riske gore siralamada kullanilan oncelik sirasi (en ciddiden en hafife).
export const RISK_ORDER = ['critical', 'high', 'medium', 'low']

// Olasilik ve etki seviyeleri.
export const LEVEL = { high: 'Yüksek', medium: 'Orta', low: 'Düşük' }

// Sistem bilesenlerinin tur adlari.
export const COMPONENT_TYPE = {
  actor: 'Aktör',
  frontend: 'Arayüz',
  api: 'API',
  service: 'Servis',
  database: 'Veritabanı',
  file_storage: 'Dosya deposu',
  auth_provider: 'Kimlik sağlayıcı',
  message_queue: 'Mesaj kuyruğu',
  external_service: 'Dış servis',
}

// Her bilesen turu icin kullanilacak ikon.
export const COMPONENT_ICON = {
  actor: 'user',
  frontend: 'layers',
  api: 'link',
  service: 'layers',
  database: 'database',
  file_storage: 'upload',
  auth_provider: 'shield',
  message_queue: 'list',
  external_service: 'external',
}

// Analiz durumlari.
export const STATUS = {
  completed: 'Tamamlandı',
  needs_info: 'Bilgi gerekli',
  off_topic: 'Konu dışı',
  failed: 'Başarısız',
}

// Izlenebilirlik kontrolunde bulunabilecek sorun turleri.
export const TRACE_KIND = {
  broken_reference: 'Kırık referans',
  threat_without_requirement: 'Gereksinimsiz tehdit',
  threat_without_test: 'Testsiz tehdit',
  requirement_without_test: 'Testsiz gereksinim',
}

// Analiz surerken ekranda gosterilen dort asama.
export const PIPELINE_STAGES = [
  'Sistem modeli çıkarılıyor',
  'STRIDE kural tabanıyla tehditler üretiliyor',
  'ASVS 5.0 gereksinimleri eşleniyor',
  'Gherkin test senaryoları yazılıyor',
]

// Karsilama ekranindaki hazir ornek sistem tanimlari.
export const EXAMPLES = [
  {
    icon: 'user',
    title: 'Profil uygulaması',
    text:
      'React arayüzü, Node.js API ve PostgreSQL kullanan bir profil uygulaması. ' +
      'Kullanıcılar e-posta ve parola ile giriş yapıyor, sunucu JWT üretiyor ve tarayıcı bu token ile istek gönderiyor. ' +
      'Kullanıcılar kendi profillerini görüntüleyip güncelleyebiliyor ve profil fotoğrafı yükleyebiliyor. ' +
      'Fotoğraflar sunucudaki bir dosya klasöründe, kullanıcı bilgileri PostgreSQL veritabanında saklanıyor.',
  },
  {
    icon: 'cart',
    title: 'E-ticaret API',
    text:
      'Mobil uygulamanın kullandığı bir e-ticaret REST API. Kullanıcılar OAuth ile giriş yapıyor, ürünleri listeleyip sepete ekliyor ve sipariş veriyor. ' +
      'Ödemeler harici bir ödeme sağlayıcısı üzerinden alınıyor, sipariş ve ürün verileri MySQL veritabanında tutuluyor. ' +
      'Sipariş onayı e-postası bir mesaj kuyruğu üzerinden e-posta servisine gönderiliyor.',
  },
  {
    icon: 'upload',
    title: 'Belge paylaşım servisi',
    text:
      'Şirket çalışanlarının belge yüklediği bir web servisi. Çalışanlar kurumsal SSO ile giriş yapıyor, PDF ve Word dosyalarını yükleyip ekip arkadaşlarıyla paylaşıyor. ' +
      'Dosyalar nesne depolama servisinde, dosya bilgileri ve paylaşım izinleri PostgreSQL veritabanında saklanıyor. ' +
      'Yüklenen dosyalar arka planda bir işçi servis tarafından virüs taramasından geçiriliyor.',
  },
]
