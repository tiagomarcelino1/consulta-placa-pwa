# Consulta Placa — PWA + backend SaaS

- PWA: https://tiagomarcelino1.github.io/consulta-placa-pwa/
- Backend (Render, plano gratuito): https://consulta-placa-api.onrender.com/health
- Repositório: https://github.com/tiagomarcelino1/consulta-placa-pwa

Consulta grátis de veículo + município/UF e relatório completo por **R$ 29,90 no Pix** (roubo/furto, gravame, Renajud, débitos, leilão, sinistro, FIPE e PDF), **sem dados do proprietário**.

## Estado atual

Backend hospedado no Render gratuito (Docker, HTTPS) e ligado ao PWA em `config.js`, ainda em **sandbox/mock**: sem `MP_ACCESS_TOKEN` e sem chave getByte/ZapCar, nenhum pagamento real é feito e nenhum dado real é consultado. Botões principais centralizados.

## Segurança anti-perda/vazamento

- Segredos só no cofre de variáveis do Render (`render.yaml` com `generateValue` para `JWT_SECRET`/`ADMIN_TOKEN`; demais `sync: false`). `.gitignore` bloqueia `.env`, chaves e dados/backups.
- HTTPS no Render + HSTS, CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store` nas APIs.
- CORS restrito a `FRONTEND_ORIGIN=https://tiagomarcelino1.github.io`.
- Rate limit por IP: consulta 30/min, auth 10/min, pedidos 20/min, webhook 120/min, admin 5/min. Corpo máximo 64 KB.
- Senhas PBKDF2, JWT HS256 (segredo ≥32 em produção), login com erro genérico e comparação em tempo constante.
- Webhook Mercado Pago: assinatura `x-signature` validada, tolerância de 5 min (anti-replay), deduplicação de eventos e liberação só com valor conferido. Produção não cobra sem `MP_WEBHOOK_SECRET` + `PUBLIC_BASE_URL`.
- Idempotência: `Idempotency-Key` do cliente nos pedidos e `X-Idempotency-Key` no Mercado Pago.
- Logs sem dados sensíveis: método, caminho com placa mascarada, status, tempo e request-id (sem corpo/token/e-mail/senha).
- Backup: escrita atômica, cópia `.bak` e recuperação automática; exportação em `GET /api/admin/backup` com `ADMIN_TOKEN` (≥32). **Limite do plano gratuito:** disco efêmero em `/tmp` — dados somem em redeploy/reinício e o serviço hiberna sem uso. Antes de clientes pagantes, migrar para Postgres gerenciado com backup ou disco persistente.
- Provedor de placa só aceita URL HTTPS; dados do proprietário são removidos recursivamente.

## Pendências para produção real

1. **Mercado Pago:** login na conta existente em Mercado Pago Developers, validar aplicação, copiar credenciais de teste (sandbox) e depois produção para o cofre do Render: `MP_ACCESS_TOKEN`, `MP_WEBHOOK_SECRET`, `MP_SANDBOX=false` só na virada. Webhook: `https://consulta-placa-api.onrender.com/webhooks/mercadopago`.
2. **API de placa:** conta/saldo getByte ou ZapCar; definir `VEHICLE_PROVIDER`, `*_URL_TEMPLATE` (HTTPS, com `{placa}` e `{tipo}`), `*_API_KEY`, `*_AUTH_HEADER` no cofre.
3. **Persistência:** Postgres gerenciado/disco persistente + rotina de backup externo antes de cobrar.

## Testes

CI (`.github/workflows/pages.yml`) compila o C#, sobe a API e testa: health, consulta grátis, cadastro, pedido idempotente, simulação sandbox, relatório, PDF, CORS permitido/negado, headers de segurança, webhook com assinatura inválida (401), backup admin e arquivo `.bak`; depois publica o PWA no GitHub Pages. Push na `main` também redeploya o Render.

DATABASE_URL=postgresql://usuario:senha@host/banco?sslmode=require
REQUIRE_DATABASE=true
