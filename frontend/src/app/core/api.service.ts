import { HttpClient } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';

import { environment } from '../../environments/environment';
import { AuthResponse, ChatMessage, Conversation, FeedItem, User } from './models';

/**
 * Django REST API ile konuşan tek servis.
 *
 * Önemli: Tarayıcı tarafında HİÇBİR kriptografik işlem yapılmaz. Tüm RSA,
 * AES-128 ve SHA-256 işlemleri backend'deki sıfırdan yazılmış crypto_engine
 * paketinde gerçekleşir; arayüz yalnızca sonuçları gösterir.
 */
@Injectable({ providedIn: 'root' })
export class ApiService {
  private readonly http = inject(HttpClient);
  private readonly baseUrl = environment.apiUrl;

  register(username: string, password: string): Observable<AuthResponse> {
    return this.http.post<AuthResponse>(`${this.baseUrl}/auth/register/`, { username, password });
  }

  login(username: string, password: string): Observable<AuthResponse> {
    return this.http.post<AuthResponse>(`${this.baseUrl}/auth/login/`, { username, password });
  }

  me(): Observable<User> {
    return this.http.get<User>(`${this.baseUrl}/auth/me/`);
  }

  users(): Observable<User[]> {
    return this.http.get<User[]>(`${this.baseUrl}/users/`);
  }

  conversation(partnerId: string): Observable<Conversation> {
    return this.http.get<Conversation>(`${this.baseUrl}/conversations/${partnerId}/`);
  }

  sendMessage(partnerId: string, text: string): Observable<ChatMessage> {
    return this.http.post<ChatMessage>(`${this.baseUrl}/conversations/${partnerId}/`, { text });
  }

  networkFeed(): Observable<{ items: FeedItem[] }> {
    return this.http.get<{ items: FeedItem[] }>(`${this.baseUrl}/network-feed/`);
  }
}
