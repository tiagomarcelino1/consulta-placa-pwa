using System.Diagnostics;
using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.RateLimiting;
using Npgsql;

// Consulta Placa — backend SaaS multiusuário (ASP.NET Core, .NET 8)
// Segredos somente por variáveis de ambiente/cofre (ver .env.example e render.yaml).
// Sem MP_ACCESS_TOKEN e/ou sem chave da API de placa, roda em sandbox/mock:
// nenhum pagamento real é criado e nenhum dado real de veículo é consultado.
// Segurança: HTTPS (proxy/Render), CORS restrito, rate limit, headers, logs sem
// dados sensíveis, webhook assinado com anti-replay, idempotência e backup atômico.

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.ConfigureKestrel(o => o.Limits.MaxRequestBodySize = 64 * 1024);
builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    o.KnownNetworks.Clear(); o.KnownProxies.Clear();
});
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    void Policy(string name, int permit) => options.AddPolicy(name, ctx =>
        RateLimitPartition.GetFixedWindowLimiter(
            ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions { PermitLimit = permit, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));
    Policy("consulta", 30); Policy("auth", 10); Policy("pedidos", 20); Policy("webhook", 120); Policy("admin", 5);
});
var app = builder.Build();

string Env(string name, string fallback = "") => Environment.GetEnvironmentVariable(name) ?? fallback;
var jsonOpts = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = true };
var preco = decimal.TryParse(Env("PRECO_RELATORIO", "29.90"), NumberStyles.Any, CultureInfo.InvariantCulture, out var p) ? p : 29.90m;
var jwtSecret = Env("JWT_SECRET");
if (string.IsNullOrWhiteSpace(jwtSecret))
{
    if (app.Environment.IsProduction())
        throw new InvalidOperationException("JWT_SECRET é obrigatório em produção.");
    jwtSecret = "dev-only-secret-troque-em-producao-0123456789";
}
if (app.Environment.IsProduction() && jwtSecret.Length < 32)
    throw new InvalidOperationException("JWT_SECRET deve ter pelo menos 32 caracteres em produção.");
var mpToken = Env("MP_ACCESS_TOKEN");
var mpSandbox = string.IsNullOrWhiteSpace(mpToken) || Env("MP_SANDBOX").Equals("true", StringComparison.OrdinalIgnoreCase);
var providerName = Env("VEHICLE_PROVIDER", "mock").ToLowerInvariant();
var allowedOrigins = Env("FRONTEND_ORIGIN", "https://tiagomarcelino1.github.io")
    .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
var store = new Store(Env("DATA_FILE", "data.json"), Env("DATABASE_URL"), jsonOpts);
if (app.Environment.IsProduction() && !store.UsesPostgres && Env("REQUIRE_DATABASE").Equals("true", StringComparison.OrdinalIgnoreCase))
    throw new InvalidOperationException("DATABASE_URL é obrigatório quando REQUIRE_DATABASE=true.");
var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };

app.UseForwardedHeaders();
if (Env("REQUIRE_HTTPS").Equals("true", StringComparison.OrdinalIgnoreCase)) app.UseHttpsRedirection();
app.Use(async (ctx, next) =>
{
    var sw = Stopwatch.StartNew();
    var requestId = Guid.NewGuid().ToString("N")[..12];
    ctx.Response.Headers["X-Request-Id"] = requestId;
    ctx.Response.Headers.XContentTypeOptions = "nosniff";
    ctx.Response.Headers.XFrameOptions = "DENY";
    ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
    ctx.Response.Headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'";
    ctx.Response.Headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
    if (ctx.Request.IsHttps) ctx.Response.Headers.StrictTransportSecurity = "max-age=31536000; includeSubDomains";
    if (ctx.Request.Path.StartsWithSegments("/api") || ctx.Request.Path.StartsWithSegments("/webhooks"))
        ctx.Response.Headers.CacheControl = "no-store";
    var origin = ctx.Request.Headers.Origin.ToString();
    if (!string.IsNullOrEmpty(origin) && allowedOrigins.Contains(origin, StringComparer.OrdinalIgnoreCase))
    {
        ctx.Response.Headers.AccessControlAllowOrigin = origin;
        ctx.Response.Headers.Vary = "Origin";
        ctx.Response.Headers.AccessControlAllowHeaders = "Content-Type, Authorization, Idempotency-Key";
        ctx.Response.Headers.AccessControlAllowMethods = "GET, POST, OPTIONS";
        ctx.Response.Headers.AccessControlMaxAge = "600";
    }
    if (ctx.Request.Method == "OPTIONS") { ctx.Response.StatusCode = 204; return; }
    try { await next(); }
    finally
    {
        // Log sem dados sensíveis: sem corpo, token, e-mail, senha ou placa completa.
        var safePath = Regex.Replace(ctx.Request.Path.ToString(), "[A-Z]{3}[0-9][A-Z0-9][0-9]{2}", "***");
        Console.WriteLine($"{requestId} {ctx.Request.Method} {safePath} {ctx.Response.StatusCode} {sw.ElapsedMilliseconds}ms");
    }
});
app.UseRateLimiter();

static string NormPlate(string? v) => Regex.Replace((v ?? "").ToUpperInvariant(), "[^A-Z0-9]", "");
static bool ValidPlate(string placa) => Regex.IsMatch(placa, "^[A-Z]{3}[0-9][A-Z0-9][0-9]{2}$");
static IResult Erro(string msg, int status = 400) => Results.Json(new { erro = msg }, statusCode: status);

string HashPassword(string senha, string saltB64)
{
    var salt = Convert.FromBase64String(saltB64);
    var hash = Rfc2898DeriveBytes.Pbkdf2(senha, salt, 120_000, HashAlgorithmName.SHA256, 32);
    return Convert.ToBase64String(hash);
}
string MakeToken(User u)
{
    static string B64(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    var header = B64(Encoding.UTF8.GetBytes("{\"alg\":\"HS256\",\"typ\":\"JWT\"}"));
    var exp = DateTimeOffset.UtcNow.AddDays(7).ToUnixTimeSeconds();
    var payload = B64(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { sub = u.Id, email = u.Email, exp })));
    using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(jwtSecret));
    var sig = B64(hmac.ComputeHash(Encoding.UTF8.GetBytes($"{header}.{payload}")));
    return $"{header}.{payload}.{sig}";
}
User? CurrentUser(HttpRequest req)
{
    var auth = req.Headers.Authorization.ToString();
    if (!auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) return null;
    var parts = auth[7..].Split('.');
    if (parts.Length != 3) return null;
    static byte[] FromB64(string s) { s = s.Replace('-', '+').Replace('_', '/'); return Convert.FromBase64String(s.PadRight(s.Length + (4 - s.Length % 4) % 4, '=')); }
    try
    {
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(jwtSecret));
        var expected = hmac.ComputeHash(Encoding.UTF8.GetBytes($"{parts[0]}.{parts[1]}"));
        if (!CryptographicOperations.FixedTimeEquals(expected, FromB64(parts[2]))) return null;
        using var doc = JsonDocument.Parse(FromB64(parts[1]));
        if (doc.RootElement.GetProperty("exp").GetInt64() < DateTimeOffset.UtcNow.ToUnixTimeSeconds()) return null;
        var id = doc.RootElement.GetProperty("sub").GetString();
        return store.Users.FirstOrDefault(u => u.Id == id);
    }
    catch { return null; }
}

// ---------- Provedor de dados do veículo (mock | getbyte | zapcar) ----------
static int PlateHash(string placa) { var h = 0; foreach (var c in placa) h = (h * 31 + c) % 9973; return h; }
object MockVehicle(string placa)
{
    var h = PlateHash(placa);
    var cars = new[] { ("Fiat", "Argo Drive 1.0"), ("Volkswagen", "Gol 1.6 MSI"), ("Chevrolet", "Onix LT"), ("Hyundai", "HB20 Comfort"), ("Toyota", "Corolla GLi") };
    var cities = new[] { ("Fortaleza", "CE"), ("São Paulo", "SP"), ("Belo Horizonte", "MG"), ("Curitiba", "PR"), ("Recife", "PE") };
    var car = cars[h % cars.Length]; var city = cities[h % cities.Length];
    return new { placa, marca = car.Item1, modelo = car.Item2, anoFabricacao = 2018 + h % 7, anoModelo = 2019 + h % 7, cor = new[] { "Branca", "Prata", "Preta", "Cinza" }[h % 4], combustivel = "Flex", municipio = city.Item1, uf = city.Item2, fonte = "sandbox/mock (demonstração)" };
}
object MockReport(string placa) => new
{
    veiculo = MockVehicle(placa),
    rouboFurto = new { situacao = "Sem registro (demonstração)" },
    gravame = new { situacao = "Sem gravame (demonstração)" },
    renajud = new { situacao = "Sem restrições (demonstração)" },
    debitos = new { total = "R$ 0,00 (demonstração)", itens = Array.Empty<object>() },
    leilao = new { situacao = "Sem passagem por leilão (demonstração)" },
    sinistro = new { situacao = "Sem sinistro (demonstração)" },
    fipe = new { valor = "R$ 62.500,00 (demonstração)" },
    fonte = "sandbox/mock"
};
static bool IsOwnerKey(string key) => Regex.IsMatch(key, "propriet|cpf|cnpj|endereco|endereço|nome.*dono|dono", RegexOptions.IgnoreCase);
static JsonElement Sanitize(JsonElement el)
{
    using var ms = new MemoryStream();
    using (var w = new Utf8JsonWriter(ms)) WriteSanitized(el, w);
    return JsonDocument.Parse(ms.ToArray()).RootElement.Clone();
    static void WriteSanitized(JsonElement e, Utf8JsonWriter w)
    {
        switch (e.ValueKind)
        {
            case JsonValueKind.Object:
                w.WriteStartObject();
                foreach (var prop in e.EnumerateObject())
                {
                    if (IsOwnerKey(prop.Name)) continue;
                    w.WritePropertyName(prop.Name); WriteSanitized(prop.Value, w);
                }
                w.WriteEndObject(); break;
            case JsonValueKind.Array:
                w.WriteStartArray();
                foreach (var item in e.EnumerateArray()) WriteSanitized(item, w);
                w.WriteEndArray(); break;
            default: e.WriteTo(w); break;
        }
    }
}
static string? FindValue(JsonElement el, params string[] aliases)
{
    if (el.ValueKind == JsonValueKind.Object)
    {
        foreach (var prop in el.EnumerateObject())
        {
            var key = Regex.Replace(prop.Name.ToLowerInvariant(), "[^a-z0-9]", "");
            if (aliases.Contains(key) && prop.Value.ValueKind is JsonValueKind.String or JsonValueKind.Number)
                return prop.Value.ToString();
        }
        foreach (var prop in el.EnumerateObject())
        {
            var found = FindValue(prop.Value, aliases);
            if (found is not null) return found;
        }
    }
    else if (el.ValueKind == JsonValueKind.Array)
    {
        foreach (var item in el.EnumerateArray())
        {
            var found = FindValue(item, aliases);
            if (found is not null) return found;
        }
    }
    return null;
}
static JsonElement? FindSection(JsonElement el, string fragment)
{
    if (el.ValueKind == JsonValueKind.Object)
    {
        foreach (var prop in el.EnumerateObject())
            if (prop.Name.Contains(fragment, StringComparison.OrdinalIgnoreCase)) return prop.Value.Clone();
        foreach (var prop in el.EnumerateObject())
        {
            var found = FindSection(prop.Value, fragment);
            if (found is not null) return found;
        }
    }
    else if (el.ValueKind == JsonValueKind.Array)
    {
        foreach (var item in el.EnumerateArray())
        {
            var found = FindSection(item, fragment);
            if (found is not null) return found;
        }
    }
    return null;
}
async Task<(object? data, string? erro)> FetchProvider(string placa, bool completa)
{
    if (providerName == "mock") return (completa ? MockReport(placa) : MockVehicle(placa), null);
    var prefix = providerName == "getbyte" ? "GETBYTE" : providerName == "zapcar" ? "ZAPCAR" : null;
    if (prefix is null) return (null, $"VEHICLE_PROVIDER inválido: '{providerName}'. Use mock, getbyte ou zapcar.");
    var template = Env($"{prefix}_URL_TEMPLATE");
    var apiKey = Env($"{prefix}_API_KEY");
    if (string.IsNullOrWhiteSpace(apiKey))
        return (null, $"Pendência: configure {prefix}_API_KEY no cofre de segredos (sandbox: chave de teste). Sem isso, use VEHICLE_PROVIDER=mock.");
    string? zapBase = null;
    HttpRequestMessage req;
    if (providerName == "zapcar")
    {
        zapBase = string.IsNullOrWhiteSpace(template) ? "https://api.zapcarconsulta.com.br" : template.TrimEnd('/');
        req = new HttpRequestMessage(HttpMethod.Post, zapBase + "/v1/consultas");
        req.Headers.TryAddWithoutValidation("Idempotency-Key", Guid.NewGuid().ToString("N"));
        req.Content = new StringContent(JsonSerializer.Serialize(new { servico = completa ? "consulta-completa" : "consulta", placa, incluir_fipe = completa }), Encoding.UTF8, "application/json");
    }
    else if (providerName == "getbyte" && string.IsNullOrWhiteSpace(template))
    {
        req = new HttpRequestMessage(HttpMethod.Post, "https://gateway.getbyte.co/api/v1/vehicles/data-v2");
        req.Content = new StringContent(JsonSerializer.Serialize(new { plate = placa }), Encoding.UTF8, "application/json");
    }
    else
    {
        var url = template.Replace("{placa}", Uri.EscapeDataString(placa)).Replace("{tipo}", completa ? "completa" : "gratis");
        if (!url.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) return (null, $"{prefix}_URL_TEMPLATE deve ser HTTPS.");
        req = new HttpRequestMessage(HttpMethod.Get, url);
    }
    using var _req = req;
    var header = Env($"{prefix}_AUTH_HEADER", "Authorization");
    var value = header.Equals("Authorization", StringComparison.OrdinalIgnoreCase) ? $"Bearer {apiKey}" : apiKey;
    req.Headers.TryAddWithoutValidation(header, value);
    try
    {
        using var resp = await http.SendAsync(req);
        var body = await resp.Content.ReadAsStringAsync();
        if (!resp.IsSuccessStatusCode) return (null, $"{providerName} respondeu {(int)resp.StatusCode}. Verifique chave/saldo/plano da API.");
        if (providerName == "zapcar" && zapBase is not null)
        {
            for (var attempt = 0; attempt < 20; attempt++)
            {
                using var created = JsonDocument.Parse(body);
                var status = created.RootElement.TryGetProperty("status", out var stEl) ? stEl.GetString() : null;
                if (status is not ("processando" or "pending" or "processing")) break;
                var consultaId = created.RootElement.GetProperty("id").GetString();
                await Task.Delay(3000);
                using var poll = new HttpRequestMessage(HttpMethod.Get, zapBase + "/v1/consultas/" + Uri.EscapeDataString(consultaId ?? ""));
                poll.Headers.TryAddWithoutValidation(header, value);
                using var pollResp = await http.SendAsync(poll);
                body = await pollResp.Content.ReadAsStringAsync();
                if (!pollResp.IsSuccessStatusCode) return (null, $"zapcar respondeu {(int)pollResp.StatusCode} ao buscar o resultado.");
            }
        }
        var clean = Sanitize(JsonDocument.Parse(body).RootElement);
        object Vehicle() => new
        {
            placa,
            marca = FindValue(clean, "marca"),
            modelo = FindValue(clean, "modelo", "versao"),
            anoFabricacao = FindValue(clean, "anofabricacao", "anofab"),
            anoModelo = FindValue(clean, "anomodelo"),
            cor = FindValue(clean, "cor"),
            combustivel = FindValue(clean, "combustivel"),
            municipio = FindValue(clean, "municipio", "cidade", "cidadeplaca"),
            uf = FindValue(clean, "uf", "estado", "ufplaca")
        };
        if (!completa)
        {
            var v = Vehicle();
            return (new { veiculo = v, fonte = providerName }.veiculo, null);
        }
        object Section(string fragment) => FindSection(clean, fragment) is JsonElement s ? s : new { situacao = "Não retornado pela fonte" };
        return (new
        {
            veiculo = Vehicle(),
            rouboFurto = Section("roubo"),
            gravame = Section("gravame"),
            renajud = Section("renajud"),
            debitos = Section("debito"),
            leilao = Section("leilao"),
            sinistro = Section("sinistro"),
            fipe = Section("fipe"),
            fonte = providerName
        }, null);
    }
    catch (Exception) { return (null, $"Falha ao consultar {providerName}. Tente novamente."); }
}

// ---------- Rotas públicas ----------
app.MapGet("/health", () => Results.Json(new { ok = true, status = "ok", mpSandbox, provedor = providerName, mercadoPagoSandbox = mpSandbox, banco = store.UsesPostgres ? "postgres" : "json-efemero", corsRestrito = true, rateLimit = true }));
app.MapGet("/api/config", () => Results.Json(new { precoRelatorio = preco, provedor = providerName, mercadoPagoConfigurado = !string.IsNullOrWhiteSpace(mpToken), sandbox = mpSandbox || providerName == "mock" }));
app.MapGet("/api/consulta/gratis/{placa}", async (string placa) =>
{
    placa = NormPlate(placa);
    if (!ValidPlate(placa)) return Erro("Placa inválida. Use ABC1234 ou ABC1D23.");
    var (data, erro) = await FetchProvider(placa, completa: false);
    return erro is not null ? Erro(erro, 503) : Results.Json(data, jsonOpts);
}).RequireRateLimiting("consulta");

// ---------- Contas (SaaS multiusuário) ----------
app.MapPost("/api/auth/registrar", (AuthRequest body) =>
{
    var email = (body.Email ?? "").Trim().ToLowerInvariant();
    if (!Regex.IsMatch(email, "^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$") || email.Length > 254 || (body.Senha ?? "").Length is < 8 or > 128)
        return Erro("Informe e-mail válido e senha entre 8 e 128 caracteres.");
    if (store.Users.Any(u => u.Email == email)) return Erro("E-mail já cadastrado. Faça login.", 409);
    var salt = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
    var user = new User { Id = Guid.NewGuid().ToString("N"), Email = email, Salt = salt, PasswordHash = HashPassword(body.Senha!, salt), CriadoEm = DateTimeOffset.UtcNow };
    store.Users.Add(user); store.Save();
    return Results.Json(new { token = MakeToken(user), email });
}).RequireRateLimiting("auth");
app.MapPost("/api/auth/login", (AuthRequest body) =>
{
    var email = (body.Email ?? "").Trim().ToLowerInvariant();
    var user = store.Users.FirstOrDefault(u => u.Email == email);
    var candidate = HashPassword(body.Senha ?? "", user?.Salt ?? Convert.ToBase64String(new byte[16]));
    if (user is null || !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(candidate), Encoding.UTF8.GetBytes(user.PasswordHash)))
        return Erro("E-mail ou senha inválidos.", 401);
    return Results.Json(new { token = MakeToken(user), email });
}).RequireRateLimiting("auth");

// ---------- Pedidos + Mercado Pago Pix ----------
object OrderView(Order o) => new { o.Id, o.Placa, preco = o.Preco, o.Status, o.Sandbox, o.PixCopiaECola, o.PixQrCodeBase64, o.CriadoEm, o.PagoEm };
app.MapPost("/api/pedidos", async (HttpRequest req, OrderRequest body) =>
{
    var user = CurrentUser(req);
    if (user is null) return Erro("Faça login para comprar o relatório.", 401);
    var placa = NormPlate(body.Placa);
    if (!ValidPlate(placa)) return Erro("Placa inválida.");
    var idemKey = req.Headers["Idempotency-Key"].ToString();
    if (idemKey.Length > 128) return Erro("Idempotency-Key inválida.");
    if (!string.IsNullOrWhiteSpace(idemKey))
    {
        var existing = store.Orders.FirstOrDefault(o => o.UserId == user.Id && o.IdempotencyKey == idemKey);
        if (existing is not null) return Results.Json(OrderView(existing), jsonOpts);
    }
    var order = new Order { Id = Guid.NewGuid().ToString("N"), UserId = user.Id, Placa = placa, Preco = preco, Status = "aguardando_pagamento", Sandbox = mpSandbox, IdempotencyKey = string.IsNullOrWhiteSpace(idemKey) ? null : idemKey, CriadoEm = DateTimeOffset.UtcNow };
    if (string.IsNullOrWhiteSpace(mpToken))
    {
        order.PixCopiaECola = $"00020101021226880014br.gov.bcb.pix2566sandbox-consulta-placa-{placa}5204000053039865405{preco.ToString("0.00", CultureInfo.InvariantCulture)}5802BR5913CONSULTA PLACA6009FORTALEZA62070503***6304MOCK";
    }
    else
    {
        // Anti-perda: não cobrar de verdade sem webhook verificável para liberar o relatório.
        if (!mpSandbox && (string.IsNullOrWhiteSpace(Env("MP_WEBHOOK_SECRET")) || string.IsNullOrWhiteSpace(Env("PUBLIC_BASE_URL"))))
            return Erro("Pendência: configure MP_WEBHOOK_SECRET e PUBLIC_BASE_URL antes de cobrar em produção.", 503);
        var payload = new Dictionary<string, object?>
        {
            ["transaction_amount"] = preco,
            ["description"] = $"Relatório completo da placa {placa}",
            ["payment_method_id"] = "pix",
            ["external_reference"] = order.Id,
            ["payer"] = new { email = user.Email }
        };
        var publicBase = Env("PUBLIC_BASE_URL").TrimEnd('/');
        if (!string.IsNullOrWhiteSpace(publicBase)) payload["notification_url"] = $"{publicBase}/webhooks/mercadopago";
        using var mpReq = new HttpRequestMessage(HttpMethod.Post, "https://api.mercadopago.com/v1/payments");
        mpReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", mpToken);
        mpReq.Headers.TryAddWithoutValidation("X-Idempotency-Key", order.Id);
        mpReq.Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
        try
        {
            using var resp = await http.SendAsync(mpReq);
            var text = await resp.Content.ReadAsStringAsync();
            if (!resp.IsSuccessStatusCode) return Erro($"Mercado Pago recusou a criação do Pix ({(int)resp.StatusCode}). Verifique MP_ACCESS_TOKEN/saldo/conta.", 502);
            using var doc = JsonDocument.Parse(text);
            var root = doc.RootElement;
            order.MpPaymentId = root.GetProperty("id").ToString();
            if (root.TryGetProperty("point_of_interaction", out var poi) && poi.TryGetProperty("transaction_data", out var td))
            {
                order.PixCopiaECola = td.TryGetProperty("qr_code", out var qr) ? qr.GetString() : null;
                order.PixQrCodeBase64 = td.TryGetProperty("qr_code_base64", out var qrb) ? qrb.GetString() : null;
            }
        }
        catch (Exception) { return Erro("Falha ao falar com o Mercado Pago. Tente novamente.", 502); }
    }
    store.Orders.Add(order); store.Save();
    return Results.Json(OrderView(order), jsonOpts);
}).RequireRateLimiting("pedidos");
app.MapGet("/api/pedidos/{id}", (HttpRequest req, string id) =>
{
    var user = CurrentUser(req);
    var order = store.Orders.FirstOrDefault(o => o.Id == id && user is not null && o.UserId == user.Id);
    return order is null ? Erro("Pedido não encontrado.", 404) : Results.Json(OrderView(order), jsonOpts);
}).RequireRateLimiting("pedidos");
app.MapPost("/api/pedidos/{id}/simular-pagamento", (HttpRequest req, string id) =>
{
    var user = CurrentUser(req);
    var order = store.Orders.FirstOrDefault(o => o.Id == id && user is not null && o.UserId == user.Id);
    if (order is null) return Erro("Pedido não encontrado.", 404);
    if (!order.Sandbox) return Erro("Simulação permitida apenas em sandbox/mock.", 403);
    if (order.Status != "pago") { order.Status = "pago"; order.PagoEm = DateTimeOffset.UtcNow; store.Save(); }
    return Results.Json(OrderView(order), jsonOpts);
}).RequireRateLimiting("pedidos");
async Task<(Order? order, IResult? erro)> PaidOrder(HttpRequest req, string id)
{
    var user = CurrentUser(req);
    var order = store.Orders.FirstOrDefault(o => o.Id == id && user is not null && o.UserId == user.Id);
    if (order is null) return (null, Erro("Pedido não encontrado.", 404));
    if (order.Status != "pago") return (null, Erro("Pagamento ainda não confirmado.", 402));
    if (order.RelatorioJson is null)
    {
        var (data, erro) = await FetchProvider(order.Placa, completa: true);
        if (erro is not null) return (null, Erro(erro, 503));
        order.RelatorioJson = JsonSerializer.Serialize(data, jsonOpts); store.Save();
    }
    return (order, null);
}
app.MapGet("/api/pedidos/{id}/relatorio", async (HttpRequest req, string id) =>
{
    var (order, erro) = await PaidOrder(req, id);
    return erro ?? Results.Content(order!.RelatorioJson!, "application/json");
}).RequireRateLimiting("pedidos");
app.MapGet("/api/pedidos/{id}/relatorio.pdf", async (HttpRequest req, string id) =>
{
    var (order, erro) = await PaidOrder(req, id);
    if (erro is not null) return erro;
    return Results.File(Pdf.Build(order!.Placa, order.RelatorioJson!), "application/pdf", $"relatorio-{order.Placa}.pdf");
}).RequireRateLimiting("pedidos");

// ---------- Backup administrativo (token só por env/cofre) ----------
app.MapGet("/api/admin/backup", (HttpRequest req) =>
{
    var adminToken = Env("ADMIN_TOKEN");
    var auth = req.Headers.Authorization.ToString();
    var presented = auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ? auth[7..] : "";
    if (adminToken.Length < 32 || !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(presented.PadRight(64)[..64]), Encoding.UTF8.GetBytes(adminToken.PadRight(64)[..64])))
        return Erro("Não autorizado.", 401);
    return Results.File(Encoding.UTF8.GetBytes(store.ExportJson()), "application/json", $"backup-consulta-placa-{DateTimeOffset.UtcNow:yyyyMMdd-HHmm}.json");
}).RequireRateLimiting("admin");

// ---------- Webhook Mercado Pago ----------
app.MapPost("/webhooks/mercadopago", async (HttpRequest req) =>
{
    var bodyText = await new StreamReader(req.Body).ReadToEndAsync();
    string? paymentId = req.Query["data.id"];
    try
    {
        using var doc = JsonDocument.Parse(bodyText);
        if (doc.RootElement.TryGetProperty("data", out var data) && data.TryGetProperty("id", out var idEl))
            paymentId ??= idEl.ToString();
    }
    catch { }
    var secret = Env("MP_WEBHOOK_SECRET");
    if (!mpSandbox && string.IsNullOrWhiteSpace(secret))
        return Erro("Webhook sem segredo configurado.", 503);
    string? eventKey = null;
    if (!string.IsNullOrWhiteSpace(secret))
    {
        if (paymentId is null) return Erro("Evento inválido.", 400);
        var signature = req.Headers["x-signature"].ToString();
        var requestId = req.Headers["x-request-id"].ToString();
        var ts = Regex.Match(signature, "ts=([^,]+)").Groups[1].Value;
        var v1 = Regex.Match(signature, "v1=([^,]+)").Groups[1].Value;
        if (!long.TryParse(ts, out var tsMs)) return Erro("Assinatura inválida.", 401);
        var eventTime = tsMs > 10_000_000_000 ? DateTimeOffset.FromUnixTimeMilliseconds(tsMs) : DateTimeOffset.FromUnixTimeSeconds(tsMs);
        if (Math.Abs((DateTimeOffset.UtcNow - eventTime).TotalMinutes) > 5)
            return Erro("Evento expirado.", 401);
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        var expected = Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes($"id:{paymentId};request-id:{requestId};ts:{ts};"))).ToLowerInvariant();
        if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(expected), Encoding.UTF8.GetBytes(v1.ToLowerInvariant())))
            return Erro("Assinatura inválida.", 401);
        eventKey = v1;
        if (store.ProcessedWebhooks.Contains(eventKey)) return Results.Json(new { ok = true, duplicado = true });
    }
    if (paymentId is not null && !string.IsNullOrWhiteSpace(mpToken))
    {
        using var getReq = new HttpRequestMessage(HttpMethod.Get, $"https://api.mercadopago.com/v1/payments/{Uri.EscapeDataString(paymentId)}");
        getReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", mpToken);
        using var resp = await http.SendAsync(getReq);
        if (resp.IsSuccessStatusCode)
        {
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
            var root = doc.RootElement;
            var status = root.TryGetProperty("status", out var st) ? st.GetString() : null;
            var extRef = root.TryGetProperty("external_reference", out var er) ? er.GetString() : null;
            var amount = root.TryGetProperty("transaction_amount", out var am) && am.TryGetDecimal(out var amt) ? amt : 0m;
            var order = store.Orders.FirstOrDefault(o => o.Id == extRef || o.MpPaymentId == paymentId);
            // Só libera com valor conferido (anti-perda/anti-fraude).
            if (order is not null && status == "approved" && amount == order.Preco && order.Status != "pago")
            {
                order.Status = "pago"; order.PagoEm = DateTimeOffset.UtcNow; order.MpPaymentId = paymentId;
            }
        }
    }
    if (eventKey is not null) { store.ProcessedWebhooks.Add(eventKey); }
    store.Save();
    return Results.Json(new { ok = true });
}).RequireRateLimiting("webhook");

app.Run();

record AuthRequest(string? Email, string? Senha);
record OrderRequest(string? Placa);
class User { public string Id { get; set; } = ""; public string Email { get; set; } = ""; public string Salt { get; set; } = ""; public string PasswordHash { get; set; } = ""; public DateTimeOffset CriadoEm { get; set; } }
class Order { public string Id { get; set; } = ""; public string UserId { get; set; } = ""; public string Placa { get; set; } = ""; public decimal Preco { get; set; } public string Status { get; set; } = ""; public bool Sandbox { get; set; } public string? IdempotencyKey { get; set; } public string? MpPaymentId { get; set; } public string? PixCopiaECola { get; set; } public string? PixQrCodeBase64 { get; set; } public string? RelatorioJson { get; set; } public DateTimeOffset CriadoEm { get; set; } public DateTimeOffset? PagoEm { get; set; } }
class Store
{
    // Produção: Postgres (DATABASE_URL) com tabelas users/orders/processed_webhooks.
    // Fallback local/sandbox: JSON atômico. Save() grava em transação no Postgres.
    private readonly string _file; private readonly string? _databaseUrl; private readonly JsonSerializerOptions _opts; private readonly object _lock = new();
    public bool UsesPostgres => !string.IsNullOrWhiteSpace(_databaseUrl);
    public List<User> Users { get; set; } = new();
    public List<Order> Orders { get; set; } = new();
    public List<string> ProcessedWebhooks { get; set; } = new();
    public Store(string file, string? databaseUrl, JsonSerializerOptions opts)
    {
        _file = file; _databaseUrl = string.IsNullOrWhiteSpace(databaseUrl) ? null : databaseUrl; _opts = opts;
        if (UsesPostgres) { InitPostgres(); LoadPostgres(); }
        else if (!TryLoad(_file)) TryLoad(_file + ".bak");
    }
    private string ConnectionString()
    {
        var url = _databaseUrl!;
        if (!url.StartsWith("postgres://", StringComparison.OrdinalIgnoreCase) && !url.StartsWith("postgresql://", StringComparison.OrdinalIgnoreCase)) return url;
        var uri = new Uri(url);
        var userInfo = uri.UserInfo.Split(':', 2);
        var b = new NpgsqlConnectionStringBuilder
        {
            Host = uri.Host, Port = uri.Port > 0 ? uri.Port : 5432,
            Database = uri.AbsolutePath.TrimStart('/'),
            Username = Uri.UnescapeDataString(userInfo[0]),
            Password = userInfo.Length > 1 ? Uri.UnescapeDataString(userInfo[1]) : "",
            SslMode = SslMode.Require, Pooling = true, MaxPoolSize = 5
        };
        return b.ConnectionString;
    }
    private void InitPostgres()
    {
        using var conn = new NpgsqlConnection(ConnectionString()); conn.Open();
        using var cmd = new NpgsqlCommand(@"
CREATE TABLE IF NOT EXISTS users (
  id text PRIMARY KEY, email text NOT NULL UNIQUE, salt text NOT NULL,
  password_hash text NOT NULL, criado_em timestamptz NOT NULL);
CREATE TABLE IF NOT EXISTS orders (
  id text PRIMARY KEY, user_id text NOT NULL REFERENCES users(id),
  placa text NOT NULL, preco numeric(12,2) NOT NULL, status text NOT NULL,
  sandbox boolean NOT NULL, idempotency_key text, mp_payment_id text,
  pix_copia_e_cola text, pix_qr_code_base64 text, relatorio_json jsonb,
  criado_em timestamptz NOT NULL, pago_em timestamptz);
CREATE UNIQUE INDEX IF NOT EXISTS orders_user_idempotency_idx
  ON orders(user_id, idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS orders_user_idx ON orders(user_id, criado_em DESC);
CREATE TABLE IF NOT EXISTS processed_webhooks (
  event_key text PRIMARY KEY, processed_at timestamptz NOT NULL DEFAULT now());", conn);
        cmd.ExecuteNonQuery();
    }
    private void LoadPostgres()
    {
        using var conn = new NpgsqlConnection(ConnectionString()); conn.Open();
        using (var cmd = new NpgsqlCommand("SELECT id,email,salt,password_hash,criado_em FROM users", conn))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) Users.Add(new User { Id=r.GetString(0), Email=r.GetString(1), Salt=r.GetString(2), PasswordHash=r.GetString(3), CriadoEm=r.GetFieldValue<DateTimeOffset>(4) });
        using (var cmd = new NpgsqlCommand("SELECT id,user_id,placa,preco,status,sandbox,idempotency_key,mp_payment_id,pix_copia_e_cola,pix_qr_code_base64,relatorio_json::text,criado_em,pago_em FROM orders", conn))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) Orders.Add(new Order { Id=r.GetString(0), UserId=r.GetString(1), Placa=r.GetString(2), Preco=r.GetDecimal(3), Status=r.GetString(4), Sandbox=r.GetBoolean(5),
                IdempotencyKey=r.IsDBNull(6)?null:r.GetString(6), MpPaymentId=r.IsDBNull(7)?null:r.GetString(7), PixCopiaECola=r.IsDBNull(8)?null:r.GetString(8),
                PixQrCodeBase64=r.IsDBNull(9)?null:r.GetString(9), RelatorioJson=r.IsDBNull(10)?null:r.GetString(10), CriadoEm=r.GetFieldValue<DateTimeOffset>(11),
                PagoEm=r.IsDBNull(12)?null:r.GetFieldValue<DateTimeOffset>(12) });
        using (var cmd = new NpgsqlCommand("SELECT event_key FROM processed_webhooks", conn))
        using (var r = cmd.ExecuteReader())
            while (r.Read()) ProcessedWebhooks.Add(r.GetString(0));
    }
    private bool TryLoad(string path)
    {
        try
        {
            if (!File.Exists(path)) return false;
            var loaded = JsonSerializer.Deserialize<StoreData>(File.ReadAllText(path), _opts);
            if (loaded is null) return false;
            Users = loaded.Users; Orders = loaded.Orders; ProcessedWebhooks = loaded.ProcessedWebhooks;
            return true;
        }
        catch { return false; }
    }
    public string ExportJson()
    {
        lock (_lock) return JsonSerializer.Serialize(new StoreData { Users = Users, Orders = Orders, ProcessedWebhooks = ProcessedWebhooks }, _opts);
    }
    public void Save()
    {
        lock (_lock)
        {
            if (UsesPostgres) { SavePostgres(); return; }
            var full = Path.GetFullPath(_file);
            var dir = Path.GetDirectoryName(full);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var tmp = full + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(new StoreData { Users = Users, Orders = Orders, ProcessedWebhooks = ProcessedWebhooks }, _opts));
            if (File.Exists(full)) File.Copy(full, full + ".bak", overwrite: true);
            File.Move(tmp, full, overwrite: true);
        }
    }
    private void SavePostgres()
    {
        using var conn = new NpgsqlConnection(ConnectionString()); conn.Open();
        using var tx = conn.BeginTransaction();
        foreach (var u in Users)
        {
            using var cmd = new NpgsqlCommand(@"INSERT INTO users(id,email,salt,password_hash,criado_em) VALUES(@id,@email,@salt,@hash,@criado)
ON CONFLICT(id) DO UPDATE SET email=EXCLUDED.email,salt=EXCLUDED.salt,password_hash=EXCLUDED.password_hash", conn, tx);
            cmd.Parameters.AddWithValue("id", u.Id); cmd.Parameters.AddWithValue("email", u.Email);
            cmd.Parameters.AddWithValue("salt", u.Salt); cmd.Parameters.AddWithValue("hash", u.PasswordHash);
            cmd.Parameters.AddWithValue("criado", u.CriadoEm); cmd.ExecuteNonQuery();
        }
        foreach (var o in Orders)
        {
            using var cmd = new NpgsqlCommand(@"INSERT INTO orders(id,user_id,placa,preco,status,sandbox,idempotency_key,mp_payment_id,pix_copia_e_cola,pix_qr_code_base64,relatorio_json,criado_em,pago_em)
VALUES(@id,@user,@placa,@preco,@status,@sandbox,@idem,@mp,@pix,@qr,@rel::jsonb,@criado,@pago)
ON CONFLICT(id) DO UPDATE SET status=EXCLUDED.status,mp_payment_id=EXCLUDED.mp_payment_id,pix_copia_e_cola=EXCLUDED.pix_copia_e_cola,
pix_qr_code_base64=EXCLUDED.pix_qr_code_base64,relatorio_json=EXCLUDED.relatorio_json,pago_em=EXCLUDED.pago_em", conn, tx);
            cmd.Parameters.AddWithValue("id", o.Id); cmd.Parameters.AddWithValue("user", o.UserId);
            cmd.Parameters.AddWithValue("placa", o.Placa); cmd.Parameters.AddWithValue("preco", o.Preco);
            cmd.Parameters.AddWithValue("status", o.Status); cmd.Parameters.AddWithValue("sandbox", o.Sandbox);
            cmd.Parameters.AddWithValue("idem", (object?)o.IdempotencyKey ?? DBNull.Value);
            cmd.Parameters.AddWithValue("mp", (object?)o.MpPaymentId ?? DBNull.Value);
            cmd.Parameters.AddWithValue("pix", (object?)o.PixCopiaECola ?? DBNull.Value);
            cmd.Parameters.AddWithValue("qr", (object?)o.PixQrCodeBase64 ?? DBNull.Value);
            cmd.Parameters.AddWithValue("rel", (object?)o.RelatorioJson ?? DBNull.Value);
            cmd.Parameters.AddWithValue("criado", o.CriadoEm);
            cmd.Parameters.AddWithValue("pago", (object?)o.PagoEm ?? DBNull.Value);
            cmd.ExecuteNonQuery();
        }
        foreach (var key in ProcessedWebhooks)
        {
            using var cmd = new NpgsqlCommand("INSERT INTO processed_webhooks(event_key) VALUES(@key) ON CONFLICT DO NOTHING", conn, tx);
            cmd.Parameters.AddWithValue("key", key); cmd.ExecuteNonQuery();
        }
        tx.Commit();
    }
    public class StoreData { public List<User> Users { get; set; } = new(); public List<Order> Orders { get; set; } = new(); public List<string> ProcessedWebhooks { get; set; } = new(); }
}
static class Pdf
{
    public static byte[] Build(string placa, string reportJson)
    {
        var lines = new List<string> { "Consulta Placa - Relatorio completo", $"Placa: {placa}", $"Gerado em: {DateTimeOffset.Now:dd/MM/yyyy HH:mm}", "Sem dados do proprietario.", "" };
        try
        {
            using var doc = JsonDocument.Parse(reportJson);
            Flatten(doc.RootElement, "", lines);
        }
        catch { lines.Add(reportJson); }
        var content = new StringBuilder("BT /F1 11 Tf 50 800 Td 14 TL\n");
        foreach (var line in lines.Take(52))
            content.Append('(').Append(Escape(line)).Append(") Tj T*\n");
        content.Append("ET");
        var objects = new List<string>
        {
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
            $"<< /Length {Encoding.ASCII.GetByteCount(content.ToString())} >>\nstream\n{content}\nendstream",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
        };
        var sb = new StringBuilder("%PDF-1.4\n");
        var offsets = new List<int>();
        for (var i = 0; i < objects.Count; i++)
        {
            offsets.Add(Encoding.ASCII.GetByteCount(sb.ToString()));
            sb.Append($"{i + 1} 0 obj\n{objects[i]}\nendobj\n");
        }
        var xref = Encoding.ASCII.GetByteCount(sb.ToString());
        sb.Append($"xref\n0 {objects.Count + 1}\n0000000000 65535 f \n");
        foreach (var off in offsets) sb.Append($"{off:D10} 00000 n \n");
        sb.Append($"trailer << /Size {objects.Count + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF");
        return Encoding.ASCII.GetBytes(sb.ToString());
    }
    private static void Flatten(JsonElement el, string prefix, List<string> lines)
    {
        if (el.ValueKind == JsonValueKind.Object)
            foreach (var prop in el.EnumerateObject()) Flatten(prop.Value, string.IsNullOrEmpty(prefix) ? prop.Name : $"{prefix}.{prop.Name}", lines);
        else if (el.ValueKind == JsonValueKind.Array)
        {
            var i = 0;
            foreach (var item in el.EnumerateArray()) Flatten(item, $"{prefix}[{i++}]", lines);
        }
        else lines.Add($"{prefix}: {el}");
    }
    private static string Escape(string s)
    {
        var normalized = s.Normalize(NormalizationForm.FormD);
        var ascii = new string(normalized.Where(c => CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.NonSpacingMark && c < 128).ToArray());
        if (ascii.Length > 110) ascii = ascii[..110];
        return ascii.Replace("\\", "\\\\").Replace("(", "\\(").Replace(")", "\\)");
    }
}
