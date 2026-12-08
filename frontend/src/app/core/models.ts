// Backend REST API'nin döndürdüğü veri yapıları (messaging/serializers.py ile birebir).

export interface User {
  id: string;
  username: string;
  public_key_fingerprint: string;
  rsa_key_size: number;
  rsa_public_e: string;
  rsa_public_n: string;
  created_at: string;
}

export interface UserBrief {
  id: string;
  username: string;
}

export interface AuthResponse {
  token: string;
  user: User;
}

/** İkili sohbetteki mesaj: yalnızca ikilinin üyesine düz metin döner. */
export interface ChatMessage {
  id: string;
  sender: UserBrief;
  is_mine: boolean;
  text: string | null;
  decrypted: boolean;
  iv: string;
  ciphertext: string;
  created_at: string;
}

export interface Conversation {
  partner: UserBrief;
  session_id: string | null;
  messages: ChatMessage[];
}

/** Ağ izleme akışı: 'text' alanı bilerek yoktur; yalnızca şifreli veri gelir. */
export interface FeedItem {
  id: string;
  session_id: string;
  pair: UserBrief[];
  sender: UserBrief;
  iv: string;
  ciphertext_hex: string;
  ciphertext_base64: string;
  decryption_attempt: { succeeded: boolean; detail: string };
  created_at: string;
}
