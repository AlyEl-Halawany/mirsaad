using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;
using Mirsaad.Infrastructure.Data;
using Mirsaad.Infrastructure.Security;
using Mirsaad.Web.Infrastructure;

namespace Mirsaad.Web.Endpoints;

public static class AuthEndpoints
{
    public static void MapAuthEndpoints(this WebApplication app)
    {
        app.MapPost("/login", LoginAsync).AllowAnonymous();
        app.MapPost("/logout", LogoutAsync).AllowAnonymous();
    }

    private static async Task<IResult> LoginAsync(
        HttpContext context,
        MirsaadDbContext db,
        PasswordHasher hasher,
        OperatorSession session)
    {
        var form = await context.Request.ReadFormAsync();
        var email = form["email"].ToString().Trim().ToLowerInvariant();
        var password = form["password"].ToString();

        var operatorRecord = await db.Operators.FirstOrDefaultAsync(o => o.Email == email);
        if (operatorRecord is null || !hasher.Verify(password, operatorRecord.PasswordHash))
        {
            // One message for both cases: an unknown address and a wrong password look the same.
            return Results.Redirect("/login?error=Those+credentials+were+not+accepted.");
        }

        await OperatorSignIn.SignInAsync(context, operatorRecord);
        await session.RecordLoginAsync(operatorRecord);
        return Results.Redirect("/");
    }

    private static async Task<IResult> LogoutAsync(HttpContext context)
    {
        await context.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        return Results.Redirect("/login");
    }
}
