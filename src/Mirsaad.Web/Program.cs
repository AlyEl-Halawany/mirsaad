using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Identity;
using Mirsaad.Domain.Detection.Ingest;
using Mirsaad.Infrastructure;
using Mirsaad.Infrastructure.Configuration;
using Mirsaad.Infrastructure.Data;
using Mirsaad.Infrastructure.Detection;
using Mirsaad.Infrastructure.Seeding;
using Mirsaad.Web.Endpoints;
using Mirsaad.Web.Hubs;
using Mirsaad.Web.Infrastructure;
using Mirsaad.Web.Realtime;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddRazorPages(options =>
{
    options.Conventions.AuthorizeFolder("/");
    options.Conventions.AllowAnonymousToPage("/Login");
});
builder.Services.AddSignalR();
builder.Services.AddMirsaadInfrastructure(builder.Configuration);
builder.Services.AddScoped<ILiveNotifier, SignalRLiveNotifier>();
builder.Services.AddHttpContextAccessor();
builder.Services.AddScoped<OperatorSession>();
builder.Services.AddSingleton<MirsaadOptionsAccessor>();
builder.Services.AddSingleton<IngestionRateLimiter>();
builder.Services.AddScoped<IHitNormalizer, AwsCloudTrailNormalizer>();
builder.Services.AddScoped<IHitNormalizer, GenericCredentialNormalizer>();

var provider = builder.Configuration["Database:Provider"] ?? "sqlite";
if (string.Equals(provider, "postgres", StringComparison.OrdinalIgnoreCase))
{
    builder.Services.AddDbContext<MirsaadDbContext>(options =>
        options.UseNpgsql(builder.Configuration.GetConnectionString("Postgres")));
}
else
{
    builder.Services.AddDbContext<MirsaadDbContext>(options =>
        options.UseSqlite(builder.Configuration.GetConnectionString("Sqlite") ?? "Data Source=mirsaad.db"));
}

builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/login";
        options.AccessDeniedPath = "/login";
        options.Cookie.Name = "mirsaad.operator";
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.ExpireTimeSpan = TimeSpan.FromHours(12);
        options.SlidingExpiration = true;
    });

builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("Operator", policy => policy.RequireAuthenticatedUser());
    options.AddPolicy("Responder", policy => policy.RequireRole("Responder", "Admin"));
    options.AddPolicy("Admin", policy => policy.RequireRole("Admin"));
});

var app = builder.Build();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/error");
}

app.UseStaticFiles();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.UseAntiforgery();

app.MapRazorPages();
app.MapHub<LiveHub>("/hubs/live");

await app.Services.InitialiseDatabaseAsync(app.Configuration);
await app.Services.SeedDemoEstateAsync(app.Configuration);

app.MapAuthEndpoints();
app.MapIngestionEndpoints();
app.MapDecoyEndpoints();
app.MapConsoleEndpoints();

app.Run();

public partial class Program;

/// <summary>Cookie helpers shared by the login page and the sign-out endpoint.</summary>
public static class OperatorSignIn
{
    public static async Task SignInAsync(HttpContext context, Operator operatorRecord)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, operatorRecord.Id.ToString()),
            new(ClaimTypes.Name, operatorRecord.DisplayName),
            new(ClaimTypes.Email, operatorRecord.Email),
            new(ClaimTypes.Role, operatorRecord.Role.ToString())
        };

        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
        await context.SignInAsync(
            CookieAuthenticationDefaults.AuthenticationScheme,
            new ClaimsPrincipal(identity),
            new AuthenticationProperties { IsPersistent = false });
    }
}
