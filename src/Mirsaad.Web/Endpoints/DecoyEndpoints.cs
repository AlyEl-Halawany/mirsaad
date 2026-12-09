using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Detection.Ingest;
using Mirsaad.Domain.Tokens;
using Mirsaad.Infrastructure.Data;
using Mirsaad.Infrastructure.Detection;

namespace Mirsaad.Web.Endpoints;

/// <summary>
/// The decoy services the platform serves itself: a console login, an API surface and the tracking
/// image inside every canary document. These are the only endpoints that are deliberately public,
/// because their whole job is to be found.
/// </summary>
public static class DecoyEndpoints
{
    private static readonly byte[] TransparentGif =
    [
        0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xFF, 0xFF, 0x21, 0xF9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2C, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3B
    ];

    public static void MapDecoyEndpoints(this WebApplication app)
    {
        app.MapGet("/d/{slug}", ShowDecoyAsync);
        app.MapPost("/d/{slug}/login", SubmitDecoyLoginAsync);
        app.MapGet("/d/{slug}/api/{**rest}", DecoyApiAsync);
        app.MapGet("/b/{beacon}.gif", BeaconAsync);
    }

    private static async Task<IResult> ShowDecoyAsync(
        string slug,
        HttpContext context,
        MirsaadDbContext db,
        HitIngestionService ingestion)
    {
        var token = await FindTokenAsync(db, slug);
        if (token is null)
        {
            return Results.NotFound();
        }

        await RecordAsync(ingestion, token, context, HitSourceKind.DecoyEndpoint, "GET", context.Request.Path, null);
        return Results.Content(DecoyPages.Login(token.PublicIdentifier), "text/html");
    }

    private static async Task<IResult> SubmitDecoyLoginAsync(
        string slug,
        HttpContext context,
        MirsaadDbContext db,
        HitIngestionService ingestion)
    {
        var token = await FindTokenAsync(db, slug);
        if (token is null)
        {
            return Results.NotFound();
        }

        var form = await context.Request.ReadFormAsync();
        var submitted = form["username"].ToString();
        var payload = JsonSerializer.Serialize(new
        {
            @event = "decoy.login",
            token = token.Tag,
            username = submitted,
            password_length = form["password"].ToString().Length,
            source_ip = context.Connection.RemoteIpAddress?.ToString(),
            user_agent = context.Request.Headers.UserAgent.ToString()
        });

        await RecordAsync(ingestion, token, context, HitSourceKind.DecoyEndpoint, "POST", context.Request.Path, payload);
        return Results.Content(DecoyPages.LoginRejected(), "text/html");
    }

    private static async Task<IResult> DecoyApiAsync(
        string slug,
        string? rest,
        HttpContext context,
        MirsaadDbContext db,
        HitIngestionService ingestion)
    {
        var token = await FindTokenAsync(db, slug);
        if (token is null)
        {
            return Results.NotFound();
        }

        await RecordAsync(ingestion, token, context, HitSourceKind.DecoyEndpoint, context.Request.Method, context.Request.Path, null);
        return Results.Json(
            new { error = "unauthorized", message = "A valid service token is required for this resource." },
            statusCode: StatusCodes.Status401Unauthorized);
    }

    private static async Task<IResult> BeaconAsync(
        string beacon,
        HttpContext context,
        MirsaadDbContext db,
        HitIngestionService ingestion)
    {
        if (beacon.Length < TokenTags.TagLength)
        {
            return Results.NotFound();
        }

        var token = await FindTokenAsync(db, beacon[..TokenTags.TagLength]);
        if (token is null)
        {
            return Results.NotFound();
        }

        await RecordAsync(ingestion, token, context, HitSourceKind.CanaryBeacon, "GET", context.Request.Path, null);
        return Results.File(TransparentGif, "image/gif");
    }

    private static async Task<Honeytoken?> FindTokenAsync(MirsaadDbContext db, string slug)
    {
        var tag = TokenTags.Normalise(slug.Length > TokenTags.TagLength ? slug[..TokenTags.TagLength] : slug);
        return await db.Tokens.FirstOrDefaultAsync(t => t.Tag == tag);
    }

    private static async Task RecordAsync(
        HitIngestionService ingestion,
        Honeytoken token,
        HttpContext context,
        HitSourceKind sourceKind,
        string method,
        string path,
        string? payload)
    {
        var body = payload ?? JsonSerializer.Serialize(new
        {
            @event = "decoy.request",
            token = token.Tag,
            method,
            path,
            source_ip = context.Connection.RemoteIpAddress?.ToString(),
            user_agent = context.Request.Headers.UserAgent.ToString()
        });

        var normalized = new NormalizedHit(
            sourceKind,
            null,
            token.Tag.ToLowerInvariant(),
            context.Connection.RemoteIpAddress?.ToString() ?? "0.0.0.0",
            context.Request.Headers.UserAgent.ToString(),
            method,
            path,
            DateTime.UtcNow,
            null,
            body,
            $"request to the decoy surface for {token.Label}");

        await ingestion.IngestAsync(normalized);
    }

    private static string Escape(string value) => System.Net.WebUtility.HtmlEncode(value);
}

/// <summary>
/// What an intruder sees. Deliberately plain and generic: no product name, no hint that this is a
/// decoy, and the same shape as the internal consoles it imitates.
/// </summary>
public static class DecoyPages
{
    public static string Login(string serviceUser) => $$"""
        <!doctype html>
        <html lang="en">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <title>Operations console</title>
          <style>
            body { margin: 0; font-family: -apple-system, "Segoe UI", Arial, sans-serif; background: #eef1f4; color: #1d2733; }
            .wrap { max-width: 360px; margin: 12vh auto; background: #fff; border: 1px solid #d5dbe2; border-radius: 6px; padding: 28px 26px 22px; box-shadow: 0 1px 2px rgba(16,24,40,.06); }
            h1 { font-size: 17px; margin: 0 0 4px; font-weight: 600; }
            p.sub { margin: 0 0 20px; color: #667085; font-size: 13px; }
            label { display: block; font-size: 12px; color: #475467; margin: 14px 0 6px; }
            input { width: 100%; box-sizing: border-box; padding: 9px 10px; border: 1px solid #cfd6de; border-radius: 4px; font-size: 14px; }
            button { margin-top: 20px; width: 100%; padding: 10px; background: #24507a; color: #fff; border: 0; border-radius: 4px; font-size: 14px; cursor: pointer; }
            .foot { margin-top: 18px; font-size: 11px; color: #98a2b3; display: flex; justify-content: space-between; }
          </style>
        </head>
        <body>
          <div class="wrap">
            <h1>Operations console</h1>
            <p class="sub">Sign in with your service account.</p>
            <form method="post" action="login">
              <label for="username">User name</label>
              <input id="username" name="username" autocomplete="off" value="{{serviceUser}}">
              <label for="password">Password</label>
              <input id="password" name="password" type="password" autocomplete="off">
              <button type="submit">Sign in</button>
            </form>
            <div class="foot"><span>build 4.18.2</span><span>internal use only</span></div>
          </div>
        </body>
        </html>
        """;

    public static string LoginRejected() => """
        <!doctype html>
        <html lang="en">
        <head><meta charset="utf-8"><title>Operations console</title>
          <style>
            body { margin: 0; font-family: -apple-system, "Segoe UI", Arial, sans-serif; background: #eef1f4; color: #1d2733; }
            .wrap { max-width: 360px; margin: 12vh auto; background: #fff; border: 1px solid #d5dbe2; border-radius: 6px; padding: 28px 26px; }
            h1 { font-size: 17px; margin: 0 0 12px; }
            p { font-size: 13px; color: #b42318; margin: 0 0 16px; }
            a { font-size: 13px; color: #24507a; }
          </style>
        </head>
        <body>
          <div class="wrap">
            <h1>Operations console</h1>
            <p>The user name or password is incorrect.</p>
            <a href="javascript:history.back()">Try again</a>
          </div>
        </body>
        </html>
        """;
}
