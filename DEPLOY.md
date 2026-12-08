# CryptoBook – Canlıya Alma (README2 · Bölüm 3)

| Katman | Platform | Yapılandırma dosyası |
|---|---|---|
| Django API + PostgreSQL | Render (ücretsiz plan) | `render.yaml` |
| Angular arayüz | Netlify (ücretsiz plan) | `netlify.toml` |

Kriptografi için ek paket kullanılmaz. Canlı ortama eklenen tek altyapı paketi `gunicorn`'dur (WSGI sunucusu).

## 0. GitHub deposu

Render ve Netlify kodu GitHub'dan çeker.

1. GitHub'da boş bir depo oluşturun (örn. `cryptobook`). README eklemeyin.
2. Yerel depoyu gönderin:

   ```powershell
   git remote add origin https://github.com/KULLANICI/cryptobook.git
   git push -u origin main
   ```

`.env`, `logs/`, `node_modules/`, derleme çıktıları ve ödev PDF'leri `.gitignore` ile dışarıda tutulur.

## 1. Backend + veritabanı (Render)

1. https://dashboard.render.com → **New → Blueprint** → GitHub deposunu seçin.
2. Render `render.yaml` dosyasını okur ve iki kaynak oluşturur:
   - `cryptobook-db`: PostgreSQL. `DATABASE_URL` web servisine otomatik bağlanır.
   - `cryptobook-api`: Django + gunicorn.
3. `CORS_ALLOWED_ORIGINS` değeri sorulduğunda şimdilik boş bırakın; 3. adımda doldurulacak.
4. `SECRET_KEY` ve `PRIVATE_KEY_VAULT_SECRET` değerlerini Render rastgele üretir.
   **`PRIVATE_KEY_VAULT_SECRET` sonradan değiştirilmemelidir**, yoksa kayıtlı kullanıcıların RSA gizli anahtarları çözülemez.
5. Kurulum bitince servis adresini not edin (örn. `https://cryptobook-api.onrender.com`). Şunu açın:
   `https://cryptobook-api.onrender.com/api/health/`

   Yanıtta `{"status": "ok"}` görünmelidir.

> Servis adı alınmışsa Render adrese ek getirir (örn. `cryptobook-api-x1y2.onrender.com`). Bu durumda `frontend/src/environments/environment.prod.ts` içindeki `apiUrl` değerini güncelleyip tekrar push edin.

Tablolar her açılışta `python manage.py migrate` ile otomatik oluşturulur.

## 2. Frontend (Netlify)

1. https://app.netlify.com → **Add new site → Import an existing project** → GitHub deposunu seçin.
2. Ayarlar `netlify.toml` dosyasından otomatik gelir:
   - base: `frontend`
   - komut: `npm run build`
   - yayın klasörü: `dist/frontend/browser`
3. **Deploy** → site adresini not edin (örn. `https://cryptobook-xyz.netlify.app`).

## 3. CORS bağlantısı

Render → `cryptobook-api` → **Environment** → `CORS_ALLOWED_ORIGINS` değerini Netlify adresi yapın. Sonda `/` olmasın:

```
https://cryptobook-xyz.netlify.app
```

Kaydettiğinizde servis yeniden başlar.

## 4. Canlı test (README2 · Adım 2–3)

1. **Normal pencere:** A olarak kayıt olun.
2. **Gizli pencere:** B olarak kayıt olun.
3. **Farklı tarayıcı veya profil:** C olarak kayıt olun.
4. A → B mesaj gönderin:
   - B mesajı düz metin olarak görmeli.
   - C, sağdaki "Genel Ağ Akışı" panelinde yalnızca IV ve şifreli metni ile "BAŞARISIZ" etiketini görmeli.
5. Aynı testi A–C ve B–C ikilileri için tekrarlayın.
6. Veritabanı kontrolü: Render → `cryptobook-db` → **Connect** → PSQL komutuyla bağlanıp şunu çalıştırın:

   ```sql
   SELECT id, iv, LEFT(ciphertext, 40) FROM messages;
   ```

   Yalnızca IV ve şifreli metin görünmelidir.
7. Log kontrolü: Render → `cryptobook-api` → **Logs**. Bu satırlarda yalnızca `iv=` ve `ciphertext=` bulunur; düz metin yoktur.

## Ücretsiz plan notları

- Render web servisi 15 dk boşta kalınca uyur. Uyandıktan sonraki ilk istek ~1 dk sürebilir; arayüz bu durumda "Sunucu uyku modundan uyanıyor olabilir" der.
- Render ücretsiz PostgreSQL 30 gün sonra sona erer. Ödev teslimi ve sunum için yeterlidir.
- RSA anahtarı saf Python ile üretildiği için ücretsiz plandaki düşük CPU'da kayıt birkaç saniye sürebilir. Gunicorn zaman aşımı bu yüzden 120 sn'dir.
