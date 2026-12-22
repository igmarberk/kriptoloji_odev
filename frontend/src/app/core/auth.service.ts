import { Injectable, computed, inject, signal } from '@angular/core';
import { Observable, map, tap } from 'rxjs';

import { ApiService } from './api.service';
import { AuthResponse, User } from './models';

const TOKEN_KEY = 'cryptobook.token';
const USER_KEY = 'cryptobook.user';

/**
 * Oturum durumu.
 *
 * Token sessionStorage'da tutulur: sessionStorage her sekmeye özeldir. Böylece
 * README2'deki 3 kullanıcı testi aynı tarayıcının 3 ayrı sekmesinde de
 * (A, B, C olarak) yapılabilir; sekme kapanınca oturum da kapanır.
 */
@Injectable({ providedIn: 'root' })
export class AuthService {
  private readonly api = inject(ApiService);

  readonly token = signal<string | null>(sessionStorage.getItem(TOKEN_KEY));
  readonly user = signal<User | null>(AuthService.readStoredUser());
  readonly isLoggedIn = computed(() => this.token() !== null && this.user() !== null);

  login(username: string, password: string): Observable<User> {
    return this.api.login(username, password).pipe(
      tap((response) => this.store(response)),
      map((response) => response.user),
    );
  }

  register(username: string, password: string): Observable<User> {
    return this.api.register(username, password).pipe(
      tap((response) => this.store(response)),
      map((response) => response.user),
    );
  }

  logout(): void {
    sessionStorage.removeItem(TOKEN_KEY);
    sessionStorage.removeItem(USER_KEY);
    this.token.set(null);
    this.user.set(null);
  }

  private store(response: AuthResponse): void {
    sessionStorage.setItem(TOKEN_KEY, response.token);
    sessionStorage.setItem(USER_KEY, JSON.stringify(response.user));
    this.token.set(response.token);
    this.user.set(response.user);
  }

  private static readStoredUser(): User | null {
    try {
      const raw = sessionStorage.getItem(USER_KEY);
      return raw ? (JSON.parse(raw) as User) : null;
    } catch {
      return null;
    }
  }
}
