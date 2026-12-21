// URL pública do backend ASP.NET Core no Render (HTTPS, sem barra no final).
// Backend em sandbox/mock até MP_ACCESS_TOKEN e API de placa serem configurados
// no cofre de segredos do Render. Vazio = mock apenas no navegador.
window.APP_CONFIG = {
  apiBase: 'https://consulta-placa-api.onrender.com'
};
