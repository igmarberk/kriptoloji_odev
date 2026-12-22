import { HttpErrorResponse } from '@angular/common/http';

import { environment } from '../../environments/environment';

const FIELD_NAMES: Record<string, string> = {
  username: 'Kullanıcı adı',
  password: 'Parola',
  text: 'Mesaj',
};

/** Backend hata yanıtını kullanıcıya gösterilecek Türkçe metne çevirir. */
export function describeError(error: unknown): string {
  if (error instanceof HttpErrorResponse) {
    if (error.status === 0) {
      // Render'ın ücretsiz planı boşta kalan servisi uyutur; ilk istek ~1 dk sürebilir.
      return environment.production
        ? 'Sunucuya ulaşılamadı. Sunucu uyku modundan uyanıyor olabilir; lütfen bir dakika sonra tekrar deneyin.'
        : 'Sunucuya ulaşılamadı. Backend çalışıyor mu? (backend klasöründe: python manage.py runserver)';
    }
    const body = error.error;
    if (body && typeof body === 'object') {
      if (typeof body.detail === 'string') {
        return body.detail;
      }
      return Object.entries(body)
        .map(([field, value]) => `${FIELD_NAMES[field] ?? field}: ${Array.isArray(value) ? value.join(' ') : value}`)
        .join(' ');
    }
  }
  return 'Beklenmeyen bir hata oluştu.';
}

/** ISO tarihini Türkçe kısa biçime çevirir: "08.12.2026 17:45". */
export function formatDateTime(iso: string): string {
  return new Date(iso).toLocaleString('tr-TR', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

const AVATAR_COLORS = ['#4267b2', '#42b72a', '#f7923b', '#8b5bd6', '#e9435a', '#1aa1b8', '#6d7d8b'];

/** Kullanıcı adından sabit bir avatar rengi seçer. */
export function avatarColor(username: string): string {
  let hash = 0;
  for (const char of username) {
    hash = (hash * 31 + char.charCodeAt(0)) >>> 0;
  }
  return AVATAR_COLORS[hash % AVATAR_COLORS.length];
}

export function initial(username: string): string {
  return username.charAt(0).toLocaleUpperCase('tr-TR');
}
