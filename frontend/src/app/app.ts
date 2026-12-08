import { Component, inject } from '@angular/core';

import { AuthService } from './core/auth.service';
import { AuthPage } from './pages/auth-page/auth-page';
import { HomePage } from './pages/home/home';

/**
 * Kök bileşen: Oturum yoksa Giriş/Kayıt ekranı, varsa 3 sütunlu ana ekran.
 */
@Component({
  selector: 'app-root',
  imports: [AuthPage, HomePage],
  template: `
    @if (auth.isLoggedIn()) {
      <app-home />
    } @else {
      <app-auth-page />
    }
  `,
})
export class App {
  protected readonly auth = inject(AuthService);
}
