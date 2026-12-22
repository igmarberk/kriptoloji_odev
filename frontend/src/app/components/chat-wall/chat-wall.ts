import { Component, ElementRef, inject, input, signal, viewChild } from '@angular/core';
import { takeUntilDestroyed, toObservable } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { catchError, of, switchMap, tap, timer } from 'rxjs';

import { ApiService } from '../../core/api.service';
import { ChatMessage, User } from '../../core/models';
import { avatarColor, describeError, formatDateTime, initial } from '../../core/ui-helpers';

/**
 * Orta sütun: Seçili kişiyle ikili mesajlaşma duvarı.
 *
 * Mesaj gönderildiğinde backend, bu ikiliye özel AES-128 anahtarını gönderenin
 * RSA gizli anahtarıyla açar ve mesajı AES-128-CBC + rastgele IV ile şifreler.
 * Sohbet okunurken yalnızca ikilinin üyesi kendi kopyasını açıp düz metni alır.
 */
@Component({
  selector: 'app-chat-wall',
  imports: [FormsModule],
  templateUrl: './chat-wall.html',
})
export class ChatWall {
  private readonly api = inject(ApiService);
  private readonly scroller = viewChild<ElementRef<HTMLElement>>('scroller');

  readonly partner = input<User | null>(null);

  protected readonly messages = signal<ChatMessage[]>([]);
  protected readonly sessionId = signal<string | null>(null);
  protected readonly loading = signal(false);
  protected readonly error = signal<string | null>(null);
  protected readonly sending = signal(false);
  protected readonly showCiphertext = signal(false);
  protected draft = '';

  protected readonly color = avatarColor;
  protected readonly letter = initial;
  protected readonly date = formatDateTime;

  constructor() {
    // Seçili kişi değiştikçe sohbeti yükle ve 3 sn'de bir yenile (yeni gelen mesajlar için).
    toObservable(this.partner)
      .pipe(
        tap(() => {
          this.messages.set([]);
          this.sessionId.set(null);
          this.error.set(null);
          this.loading.set(true);
        }),
        switchMap((partner) =>
          partner
            ? timer(0, 3000).pipe(
                switchMap(() =>
                  this.api.conversation(partner.id).pipe(
                    catchError((error) => {
                      this.error.set(describeError(error));
                      return of(null);
                    }),
                  ),
                ),
              )
            : of(null),
        ),
        takeUntilDestroyed(),
      )
      .subscribe((conversation) => {
        this.loading.set(false);
        if (!conversation) {
          return;
        }
        this.error.set(null);
        const previousCount = this.messages().length;
        this.messages.set(conversation.messages);
        this.sessionId.set(conversation.session_id);
        if (conversation.messages.length !== previousCount) {
          this.scrollToBottom();
        }
      });
  }

  protected send(): void {
    const partner = this.partner();
    const text = this.draft.trim();
    if (!partner || !text || this.sending()) {
      return;
    }
    this.sending.set(true);
    this.api.sendMessage(partner.id, text).subscribe({
      next: (message) => {
        this.sending.set(false);
        this.draft = '';
        this.messages.update((list) => (list.some((m) => m.id === message.id) ? list : [...list, message]));
        this.scrollToBottom();
      },
      error: (error) => {
        this.sending.set(false);
        this.error.set(describeError(error));
      },
    });
  }

  protected onKeydown(event: KeyboardEvent): void {
    // Enter: gönder, Shift+Enter: yeni satır
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      this.send();
    }
  }

  private scrollToBottom(): void {
    setTimeout(() => {
      const element = this.scroller()?.nativeElement;
      if (element) {
        element.scrollTop = element.scrollHeight;
      }
    });
  }
}
