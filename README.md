# Consulta Placa — PWA + backend SaaS

Serviço web de consulta de placa, instalável como aplicativo (PWA, mesmo padrão dos apps jogo/padre), com backend **C# ASP.NET Core** multiusuário.

- **Consulta grátis:** dados do veículo + município/UF.
- **Relatório completo — R$ 29,90 no Pix:** roubo/furto, gravame, Renajud, débitos, leilão, sinistro, tabela FIPE e PDF.
- **Sem dados do proprietário:** nome/CPF/CNPJ/endereço são removidos no backend antes de responder ou salvar (LGPD).

## Estado atual: sandbox/mock

Publicado no GitHub Pages em modo **demonstração**: sem backend configurado, a consulta e o Pix são simulados e rotulados como sandbox/mock. Nenhum pagamento real é feito e nenhum dado real é consultado.

## Arquitetura

| Parte | Onde |
|---|---|
| PWA (HTML/CSS/JS, manifest, service worker, botão Instalar) | `index.html`, `config.js`, `manifest.webmanifest`, `sw.js` |
| Backend ASP.NET Core (.NET 8): contas JWT, pedidos, Pix, webhook, PDF | `backend/ConsultaPlaca.Api/Program.cs` |
| Deploy do backend | `backend/Dockerfile` |
| Variáveis de ambiente | `.env.example` |
| CI + GitHub Pages (gera ícones 192/512/maskable e compila o backend) | `.github/workflows/pages.yml` |

## Como colocar em produção (pendências exatas)

1. **Hospedar o backend** (VPS/Render/Railway/Azure etc.) com o `backend/Dockerfile` e volume persistente para `/data`.
2. **Mercado Pago:** entrar na sua conta em Mercado Pago Developers, criar/validar a aplicação e copiar as credenciais. Definir no backend `MP_ACCESS_TOKEN` (teste = sandbox; produção = cobrança real), `MP_WEBHOOK_SECRET` e `PUBLIC_BASE_URL` (URL pública do backend; o webhook é `POST /webhooks/mercadopago`). Sem login/token da sua conta, esta etapa não pode ser concluída por terceiros.
3. **API de placa (getByte ou ZapCar):** contratar/validar saldo na conta do provedor e definir `VEHICLE_PROVIDER=getbyte` ou `zapcar`, além de `GETBYTE_URL_TEMPLATE`/`ZAPCAR_URL_TEMPLATE` (com `{placa}` e `{tipo}` = `gratis`|`completa`), `*_API_KEY` e, se necessário, `*_AUTH_HEADER`, conforme a documentação do seu contrato. Sem conta/saldo/chave, permanece `VEHICLE_PROVIDER=mock`.
4. **Ligar o frontend:** em `config.js`, definir `apiBase` com a URL pública do backend e fazer push (o GitHub Pages republica sozinho).
5. Definir `JWT_SECRET` forte e `FRONTEND_ORIGIN=https://tiagomarcelino1.github.io` no backend.

## Rodar localmente

```bash
dotnet run --project backend/ConsultaPlaca.Api
# GET  /health
# GET  /api/consulta/gratis/ABC1D23
# POST /api/auth/registrar  {"email":"voce@email.com","senha":"12345678"}
# POST /api/pedidos         {"placa":"ABC1D23"}   (Authorization: Bearer <token>)
# POST /api/pedidos/{id}/simular-pagamento          (só sandbox/mock)
# GET  /api/pedidos/{id}/relatorio
# GET  /api/pedidos/{id}/relatorio.pdf
# POST /webhooks/mercadopago
```

Frontend: sirva a raiz do repo com qualquer servidor estático (ou abra a URL do GitHub Pages) e use **Instalar aplicativo** no navegador do celular.

## Observações

- Persistência atual em arquivo JSON (`DATA_FILE`); para escala, migrar `Store` para Postgres/SQL Server.
- Os dados exibidos dependem da fonte contratada; confira sempre nos órgãos oficiais.
