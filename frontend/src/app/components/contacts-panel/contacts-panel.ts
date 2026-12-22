import { Component, inject, input, output } from '@angular/core';

import { AuthService } from '../../core/auth.service';
import { User } from '../../core/models';
import { avatarColor, formatDateTime, initial } from '../../core/ui-helpers';

/** Sol sütun: giriş yapan kullanıcının profil kartı ve diğer kullanıcılar. */
@Component({
  selector: 'app-contacts-panel',
  template: `
    @if (auth.user(); as me) {
      <section class="card profile-card">
        <span class="avatar avatar-lg" [style.background]="color(me.username)">{{ letter(me.username) }}</span>
        <div class="profile-info">
          <div class="profile-name">{{ me.username }}</div>
          <div class="muted">Kayıt: {{ date(me.created_at) }}</div>
        </div>
        <dl class="key-details">
          <dt>RSA anahtarı</dt>
          <dd>{{ me.rsa_key_size }} bit, e = {{ hexToDecimal(me.rsa_public_e) }}</dd>
          <dt>Parmak izi (SHA-256)</dt>
          <dd class="mono">{{ me.public_key_fingerprint }}</dd>
          <dt>Modül n (ilk 24 hex)</dt>
          <dd class="mono">{{ me.rsa_public_n.slice(0, 24) }}…</dd>
        </dl>
      </section>
    }

    <section class="card">
      <h2 class="card-title">Kişiler</h2>
      @for (contact of contacts(); track contact.id) {
        <button
          type="button"
          class="contact"
          [class.active]="contact.id === selectedId()"
          (click)="selectContact.emit(contact)"
        >
          <span class="avatar" [style.background]="color(contact.username)">{{ letter(contact.username) }}</span>
          <span class="contact-text">
            <span class="contact-name">{{ contact.username }}</span>
            <span class="contact-fp mono">{{ contact.public_key_fingerprint }}</span>
          </span>
        </button>
      } @empty {
        <p class="muted padded">Henüz başka kullanıcı yok. Başka bir sekmede (ör. gizli sekme) yeni bir kullanıcı kaydedin.</p>
      }
    </section>
  `,
})
export class ContactsPanel {
  protected readonly auth = inject(AuthService);

  readonly contacts = input.required<User[]>();
  readonly selectedId = input<string | null>(null);
  readonly selectContact = output<User>();

  protected readonly color = avatarColor;
  protected readonly letter = initial;
  protected readonly date = formatDateTime;

  protected hexToDecimal(hex: string): string {
    return BigInt('0x' + hex).toString();
  }
}
