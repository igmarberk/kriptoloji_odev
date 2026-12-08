import { Component, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { catchError, of, switchMap, timer } from 'rxjs';

import { ChatWall } from '../../components/chat-wall/chat-wall';
import { ContactsPanel } from '../../components/contacts-panel/contacts-panel';
import { NetworkMonitor } from '../../components/network-monitor/network-monitor';
import { TopBar } from '../../components/top-bar/top-bar';
import { ApiService } from '../../core/api.service';
import { User } from '../../core/models';

/**
 * Ana ekran (README2 - 3 sütunlu yerleşim):
 *   Sol   : Profil kartı + kişiler
 *   Orta  : Seçili kişiyle ikili mesajlaşma duvarı (çözülmüş)
 *   Sağ   : 3. kişi gözlem / ağ izleme akışı (yalnızca şifreli)
 */
@Component({
  selector: 'app-home',
  imports: [TopBar, ContactsPanel, ChatWall, NetworkMonitor],
  template: `
    <app-top-bar />
    <div class="layout">
      <aside class="col-left">
        <app-contacts-panel [contacts]="contacts()" [selectedId]="selected()?.id ?? null" (selectContact)="selected.set($event)" />
      </aside>
      <main class="col-center">
        <app-chat-wall [partner]="selected()" />
      </main>
      <aside class="col-right">
        <app-network-monitor />
      </aside>
    </div>
  `,
})
export class HomePage {
  private readonly api = inject(ApiService);

  protected readonly contacts = signal<User[]>([]);
  protected readonly selected = signal<User | null>(null);

  constructor() {
    // Yeni kayıt olan kullanıcıların listeye düşmesi için kişiler 10 sn'de bir yenilenir.
    timer(0, 10000)
      .pipe(
        switchMap(() => this.api.users().pipe(catchError(() => of(null)))),
        takeUntilDestroyed(),
      )
      .subscribe((users) => {
        if (users) {
          this.contacts.set(users);
        }
      });
  }
}
