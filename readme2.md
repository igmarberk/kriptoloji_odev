\# Kriptoloji Projesi — Mimari, Arayüz ve Test Dokümanı (README2)



Bu doküman; \*\*Angular + Python Django + PostgreSQL\*\* yığını üzerinde çalışan, sıfırdan kodlanmış \*\*RSA + AES-128\*\* hibrit şifreleme tabanlı 3 kullanıcılı güvenli mesajlaşma uygulamasının arayüz tasarımını, veritabanı şemasını ve canlı test (deployment) adımlarını tanımlar.



\---



\## 1. Arayüz Tasarımı: Klasik Basit Facebook Klonu ("CryptoBook")



Uygulama arayüzü, eski/klasik Facebook tasarımının sadeleştirilmiş bir klonu olarak kurgulanmıştır:



\* \*\*Üst Navigasyon Barı (`#3b5998` Klasik Mavi):\*\*

&#x20; \* Sol tarafta uygulama logosu (\*\*CryptoBook\*\*).

&#x20; \* Sağ tarafta giriş yapmış kullanıcının adı, kendi RSA Public Key parmak izi (özeti) ve \*\*Çıkış Yap\*\* butonu.

\* \*\*3 Sütunlu Ana Yerleşim:\*\*

&#x20; \* \*\*Sol Sütun (Kişiler \& Profil):\*\* Kullanıcının profil kartı ve sisteme kayıtlı diğer kullanıcıların listesi (örneğin A kullanıcısı giriş yaptığında listede B ve C görünür; tıklandığında ilgili ikili sohbet açılır).

&#x20; \* \*\*Orta Sütun (İkili Mesajlaşma Duvarı):\*\* Seçilen kullanıcıyla yapılan özel sohbet alanı. Gönderilen mesajlar arka planda o ikiliye özel AES-128 anahtarı ve Rastgele IV ile şifrelenir; yalnızca sohbetin iki tarafı mesajı deşifre edip düz metin (plaintext) olarak okur.

&#x20; \* \*\*Sağ Sütun (3. Kişi Gözlem / Ağ İzleme Akışı):\*\* Sistemdeki \*\*diğer kullanıcı ikilileri arasındaki\*\* mesaj trafiğini canlı gösteren "Genel Ağ Akışı" paneli. Kullanıcı kendisinin dahil olmadığı bir ikilinin (örneğin C kullanıcısı, A ile B'nin) mesajlarına baktığında, ilgili ikilinin AES anahtarına ve RSA gizli anahtarına sahip olmadığı için mesajları \*\*yalnızca şifreli (Ciphertext - Hex/Base64)\*\* formatta görür.



\---



\## 2. Kullanıcı Kaydı ve PostgreSQL Veritabanı Mimarisi



Uygulama yayına (publish) alındığında gerçek zamanlı kullanıcı açılabilmesi ve tüm anahtarların güvenli tutulması için 3 temel tablo kullanılır:



\### A. `Users` Tablosu (Kullanıcılar ve RSA Anahtarları)

Kullanıcı kayıt ekranından (`Register`) kullanıcı adı ve parola ile hesap açtığında:

1\. Parola hiçbir zaman düz metin kaydedilmez; sıfırdan/standart kütüphaneyle özetlenmiş (SHA-256 + Salt) biçimde `password\_hash` alanına yazılır.

2\. Sıfırdan kodlanan \*\*RSA sınıfı\*\* tetiklenir ve kullanıcıya özel `(e, n)` açık anahtarı ile `(d, n)` gizli anahtarı üretilir.



| Sütun Adı | Veri Tipi | Açıklama |

| :--- | :--- | :--- |

| `id` | UUID / Serial | Birincil anahtar |

| `username` | VARCHAR(50) | Benzersiz kullanıcı adı (Örn: `user\_a`, `user\_b`, `user\_c`) |

| `password\_hash` | TEXT | Tuzlanmış (salted) parola özeti |

| `rsa\_public\_e` | TEXT | Kullanıcının RSA açık anahtar üssü ($e$) |

| `rsa\_public\_n` | TEXT | Kullanıcının RSA modül değeri ($n$) |

| `rsa\_private\_d` | TEXT | Kullanıcının RSA gizli anahtar üssü ($d$) |

| `created\_at` | TIMESTAMP | Kayıt tarihi |



\### B. `PairSessions` Tablosu (İkili Anahtar Ayrımı: A-B, A-C, B-C)

İki kullanıcı ilk kez mesajlaşma başlattığında arka planda o ikiliye özel \*\*128-bit rastgele bir AES oturum anahtarı\*\* üretilir. Bu AES anahtarı veritabanına açık yazılmaz; hem 1. kullanıcının hem 2. kullanıcının RSA Public Key'i ile ayrı ayrı şifrelenerek saklanır:



| Sütun Adı | Veri Tipi | Açıklama |

| :--- | :--- | :--- |

| `id` | UUID / Serial | Sohbet oturum kimliği |

| `user1\_id` | FK (`Users`) | 1. Kullanıcı |

| `user2\_id` | FK (`Users`) | 2. Kullanıcı |

| `enc\_aes\_key\_user1` | TEXT | İkili AES anahtarının `user1` RSA Public Key ile şifreli hali |

| `enc\_aes\_key\_user2` | TEXT | İkili AES anahtarının `user2` RSA Public Key ile şifreli hali |



\### C. `Messages` Tablosu (Şifreli Mesaj Kayıtları)

Atılan her mesajda \*\*Rastgele IV (16 byte)\*\* üretilir ve ilgili ikilinin AES-128 anahtarıyla \*\*CBC modunda\*\* şifrelenir. Veritabanında düz metin sütunu bulunmaz:



| Sütun Adı | Veri Tipi | Açıklama |

| :--- | :--- | :--- |

| `id` | UUID / Serial | Mesaj kimliği |

| `session\_id` | FK (`PairSessions`) | İlgili ikili oturum (A-B, A-C veya B-C) |

| `sender\_id` | FK (`Users`) | Mesajı gönderen kullanıcı |

| `ciphertext` | TEXT | AES-128 (CBC) ile şifrelenmiş mesaj (Hex/Base64) |

| `iv` | VARCHAR(64) | Her mesaj için rastgele üretilen Initialization Vector |

| `created\_at` | TIMESTAMP | Gönderim zamanı |



\---



\## 3. Yayınlama (Publish) ve Canlı Test Planı



\### Adım 1: Canlıya Alma (Deployment)

\* \*\*Backend (Django) + Veritabanı (PostgreSQL):\*\* Render veya Railway üzerine tek repodan deploy edilir; ortam değişkenleri (`DATABASE\_URL`, `SECRET\_KEY`, `ALLOWED\_HOSTS`) tanımlanır.

\* \*\*Frontend (Angular):\*\* Vercel veya Netlify üzerine deploy edilir ve `environment.prod.ts` içindeki API adresi canlı Django URL'sine bağlanır.



\### Adım 2: 3 Farklı Tarayıcı Oturumu ile İzolasyon Testi

Canlı URL açıldıktan sonra 3 kullanıcı senaryosu eşzamanlı test edilir:

1\. \*\*1. Pencere (Normal Tarayıcı):\*\* `Kullanıcı A` olarak kayıt olunur ve giriş yapılır.

2\. \*\*2. Pencere (Gizli Sekme / Incognito):\*\* `Kullanıcı B` olarak kayıt olunur ve giriş yapılır.

3\. \*\*3. Pencere (Farklı Tarayıcı veya 2. Profil):\*\* `Kullanıcı C` olarak kayıt olunur ve giriş yapılır.



\### Adım 3: Doğrulama Kontrolleri

\* \*\*Test 1 (İkili İletişim):\*\* A, sol menüden B'yi seçip mesaj gönderir. B kendi ekranında mesajı çözülmüş (düz metin) olarak görür.

\* \*\*Test 2 (3. Kişi İzolasyonu):\*\* C kendi ekranındaki sağ panelden (Ağ İzleme Akışı) A ve B arasındaki sohbete baktığında mesajı çözemez ve yalnızca şifreli (`ciphertext`) veriyi görür. Aynı test A-C ve B-C ikilileri için tekrarlanır.

\* \*\*Test 3 (Veritabanı ve Log Kontrolü):\*\* PostgreSQL yönetim panelinden `Messages` tablosu sorgulanır ve tüm satırların yalnızca `ciphertext` ve `iv` içerdiği, backend sunucu loglarında düz metin bulunmadığı doğrulanır.

