import { Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';

import { AuthService } from '../../core/auth.service';
import { describeError } from '../../core/ui-helpers';

type Mode = 'login' | 'register';

/**
 * Giriş / Kayıt ekranı.
 * Kayıtta backend: parolayı SHA-256 + tuz ile özetler ve kullanıcıya özel
 * RSA anahtar çiftini sıfırdan yazılmış RSA sınıfıyla üretir.
 */
@Component({
  selector: 'app-auth-page',
  imports: [FormsModule],
  templateUrl: './auth-page.html',
})
export class AuthPage {
  private readonly auth = inject(AuthService);

  protected readonly mode = signal<Mode>('login');
  protected readonly busy = signal(false);
  protected readonly error = signal<string | null>(null);

  protected username = '';
  protected password = '';
  protected passwordRepeat = '';

  protected switchMode(mode: Mode): void {
    this.mode.set(mode);
    this.error.set(null);
    this.password = '';
    this.passwordRepeat = '';
  }

  protected submit(): void {
    const username = this.username.trim();
    if (!username || !this.password) {
      this.error.set('Kullanıcı adı ve parola gereklidir.');
      return;
    }
    if (this.mode() === 'register' && this.password !== this.passwordRepeat) {
      this.error.set('Parolalar eşleşmiyor.');
      return;
    }

    this.busy.set(true);
    this.error.set(null);
    const request =
      this.mode() === 'login' ? this.auth.login(username, this.password) : this.auth.register(username, this.password);

    request.subscribe({
      next: () => this.busy.set(false),
      error: (error) => {
        this.busy.set(false);
        this.error.set(describeError(error));
      },
    });
  }
}
