// Canlı ortam (README2 - 3. Adım 1): Angular, Netlify'dan servis edilir ve
// Render'daki Django API'sine bağlanır. Render servis adı farklı çıkarsa
// (örn. cryptobook-api-xyz.onrender.com) bu adres ona göre güncellenmelidir.
export const environment = {
  production: true,
  apiUrl: 'https://cryptobook-api.onrender.com/api',
};
