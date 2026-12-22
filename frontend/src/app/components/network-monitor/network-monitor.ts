import { Component, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { catchError, of, switchMap, timer } from 'rxjs';

import { ApiService } from '../../core/api.service';
import { FeedItem } from '../../core/models';
import { describeError, formatDateTime } from '../../core/ui-helpers';

type CipherFormat = 'hex' | 'base64';

/**
 * Sağ sütun: 3. kişi gözlem / ağ izleme akışı.
 *
 * Giriş yapan kullanıcının DAHİL OLMADIĞI ikililerin mesaj trafiği gösterilir.
 * Backend bu mesajlar için düz metin hiç üretmez; yalnızca IV + şifreli metin
 * ve gözlemcinin kendi RSA gizli anahtarıyla yaptığı (başarısız) çözme
 * denemesinin sonucunu döndürür.
 */
@Component({
  selector: 'app-network-monitor',
  template: `
    <section class="card monitor">
      <header class="monitor-header">
        <h2 class="card-title">Genel Ağ Akışı</h2>
        <div class="segmented">
          <button type="button" [class.active]="format() === 'hex'" (click)="format.set('hex')">Hex</button>
          <button type="button" [class.active]="format() === 'base64'" (click)="format.set('base64')">Base64</button>
        </div>
      </header>
      <p class="muted small padded">
        Dahil olmadığınız ikililerin trafiği. Bu ikililerin AES-128 anahtarı yalnızca kendi üyelerinin RSA
        açık anahtarlarıyla şifrelendiği için içerik size yalnızca şifreli görünür.
      </p>

      @if (error()) {
        <p class="form-error padded">{{ error() }}</p>
      }

      <div class="monitor-list">
        @for (item of items(); track item.id) {
          <article class="packet">
            <div class="packet-head">
              <span class="pair">{{ item.pair[0].username }} ↔ {{ item.pair[1].username }}</span>
              <span class="muted small">{{ date(item.created_at) }}</span>
            </div>
            <div class="small">Gönderen: <strong>{{ item.sender.username }}</strong></div>
            <div class="packet-field"><span class="label">IV</span><span class="mono">{{ item.iv }}</span></div>
            <div class="packet-field">
              <span class="label">Şifreli</span>
              <span class="mono cipher">{{ format() === 'hex' ? item.ciphertext_hex : item.ciphertext_base64 }}</span>
            </div>
            <div class="badge" [class.badge-danger]="!item.decryption_attempt.succeeded" [title]="item.decryption_attempt.detail">
              {{ item.decryption_attempt.succeeded ? 'Çözme denemesi: BAŞARILI (beklenmeyen)' : 'Çözme denemesi: BAŞARISIZ' }}
            </div>
          </article>
        } @empty {
          <p class="muted center padded">Diğer ikililer arasında henüz trafik yok.</p>
        }
      </div>
    </section>
  `,
})
export class NetworkMonitor {
  private readonly api = inject(ApiService);

  protected readonly items = signal<FeedItem[]>([]);
  protected readonly error = signal<string | null>(null);
  protected readonly format = signal<CipherFormat>('hex');
  protected readonly date = formatDateTime;

  constructor() {
    timer(0, 4000)
      .pipe(
        switchMap(() =>
          this.api.networkFeed().pipe(
            catchError((error) => {
              this.error.set(describeError(error));
              return of(null);
            }),
          ),
        ),
        takeUntilDestroyed(),
      )
      .subscribe((response) => {
        if (response) {
          this.error.set(null);
          this.items.set(response.items);
        }
      });
  }
}
