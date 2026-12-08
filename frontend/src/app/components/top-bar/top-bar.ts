import { Component, inject } from '@angular/core';

import { AuthService } from '../../core/auth.service';
import { avatarColor, initial } from '../../core/ui-helpers';

/** Üst navigasyon barı: logo, kullanıcı adı, RSA açık anahtar parmak izi, çıkış. */
@Component({
  selector: 'app-top-bar',
  template: `
    <header class="top-bar">
      <div class="top-bar-inner">
        <span class="logo">cryptobook</span>
        @if (auth.user(); as user) {
          <div class="top-bar-user">
            <span class="avatar avatar-sm" [style.background]="color(user.username)">{{ letter(user.username) }}</span>
            <span class="top-bar-name">{{ user.username }}</span>
            <span class="top-bar-fingerprint" title="RSA-{{ user.rsa_key_size }} açık anahtarınızın SHA-256 parmak izi">
              RSA-{{ user.rsa_key_size }} · {{ user.public_key_fingerprint }}
            </span>
            <button type="button" class="btn btn-bar" (click)="auth.logout()">Çıkış Yap</button>
          </div>
        }
      </div>
    </header>
  `,
})
export class TopBar {
  protected readonly auth = inject(AuthService);
  protected readonly color = avatarColor;
  protected readonly letter = initial;
}
