Kriptoloji dersi projem için 3 kullanıcılı (A, B ve C) güvenli bir mesajlaşma uygulaması geliştireceğiz. Kodların eksiksiz ve tam çalışır olması için projeyi 3 aşamada ilerleteceğiz.

zip içindeki 2 pdf'ide dikkatlice oku ve bu kuralları hiçbir zaman atlama gerekirse her adımda sorgula uyarlılığı.
bütün aşamalar bitip testler bittikten sonra yazım kılavuzuyla ilgileneceğiz.



\### Teknoloji Yığını

\- Frontend: Angular

\- Backend: Python Django (Django REST Framework)

\- Veritabanı: PostgreSQL



\### Kriptografik Kurallar (Kesinlikle Uyulacak)

1\. Python tarafında `cryptography`, `PyCryptodome`, `rsa` gibi HİÇBİR hazır şifreleme kütüphanesi kullanılmayacak. Tüm kriptografik işlemler yalnızca Python standart kütüphaneleri (`os`, `math`, `secrets`, `random` vb.) ile sıfırdan matematiksel olarak kodlanacak.

2\. Hibrit mimari olarak \*\*RSA + AES-128\*\* kullanacağız:

&#x20;  - \*\*RSA Sınıfı:\*\* Büyük asal sayı üretimi (Miller-Rabin), Öklid/Genişletilmiş Öklid algoritmasıyla modüler ters alma ($d$), açık/gizli anahtar çifti üretimi, şifreleme ve deşifreleme adımları sıfırdan yazılacak.

&#x20;  - \*\*AES-128 Sınıfı:\*\* S-Box tablosu, `SubBytes`, `ShiftRows`, `MixColumns`, `AddRoundKey`, Key Expansion (Anahtar Genişletme) ve PKCS#7 padding adımları sıfırdan kodlanacak. Blok şifreleme modu olarak \*\*CBC\*\* kullanılacak ve her mesajda \*\*Rastgele IV (Initialization Vector)\*\* üretilecek.

3\. Kriptografik modüller SOLID ve OOP prensiplerine uygun şekilde (örneğin `crypto\_engine/` paketi altında `rsa.py` ve `aes.py` olarak) uygulama katmanlarından izole edilecek. Her fonksiyonun ve matematiksel adımın içine işleyişi açıklayan detaylı Türkçe yorum satırları eklenecek.



\### Uygulama, İzolasyon ve Veritabanı Kuralları

1\. \*\*3 Kullanıcı İzolasyonu:\*\* Sistemde A, B ve C kullanıcıları olacak. Her kullanıcı kendi RSA açık/gizli anahtar çiftine sahip olacak. Her ikili eşleşme (A-B, A-C, B-C) için birbirinden bağımsız bir AES-128 oturum anahtarı üretilecek ve bu AES anahtarı yalnızca ilgili iki kullanıcının RSA açık anahtarlarıyla şifrelenerek saklanacak.

2\. \*\*Sohbet İzolasyonu:\*\* A ve B mesajlaşırken, C kullanıcısı bu mesajları sistemde veya arayüzde görüntülemeye çalıştığında mesajı çözemeyecek ve yalnızca şifreli (ciphertext - Hex/Base64) halini görecek. Aynı izolasyon tüm ikililer (A-C, B-C) için geçerli olacak.

3\. \*\*Veritabanı ve Log Güvenliği:\*\* PostgreSQL veritabanı tablolarında ve Django backend loglarında hiçbir mesaj düz metin (plaintext) olarak yer almayacak; yalnızca şifreli içerik ve IV değeri kaydedilecek/loglanacak.



\### Çalışma Planı

\- \*\*1. Aşama (Şimdi başla):\*\* Proje klasör yapısını oluştur ve `crypto\_engine/` altındaki sıfırdan yazılmış `RSA` ile `AES128` Python sınıflarını, çalışma mantığını doğrulayan küçük bir test bloğuyla birlikte eksiksiz kodla.

\- \*\*2. Aşama (Ben onay verince):\*\* Django modellerini, PostgreSQL bağlantısını, şifreli loglama yapısını ve REST API uçlarını kodla.

\- \*\*3. Aşama (Ben onay verince):\*\* A, B ve C kullanıcıları arasında geçiş yapıp mesajlaşmayı ve 3. kişinin şifreli görme senaryosunu test edebileceğimiz Angular arayüzünü kodla.



Şimdi yalnızca 1. Aşama ile başla.

