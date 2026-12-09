using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Mirsaad.Domain.Common;
using Mirsaad.Domain.Correlation;
using Mirsaad.Domain.Tokens;
using Mirsaad.Domain.Detection.Ingest;
using Mirsaad.Infrastructure.Composition;
using Mirsaad.Infrastructure.Configuration;
using Mirsaad.Infrastructure.Detection;
using Mirsaad.Infrastructure.Evidence;
using Mirsaad.Infrastructure.Playbooks;
using Mirsaad.Infrastructure.Seeding;
using Mirsaad.Infrastructure.Security;
using Mirsaad.Infrastructure.Time;

namespace Mirsaad.Infrastructure;

public static class InfrastructureServiceCollectionExtensions
{
    public static IServiceCollection AddMirsaadInfrastructure(this IServiceCollection services, IConfiguration configuration)
    {
        var options = MirsaadOptions.FromConfiguration(configuration);
        services.AddSingleton(options);
        services.AddSingleton<CredentialFactory>();
        services.AddSingleton<PasswordHasher>();
        services.AddSingleton<IClock, SystemClock>();
        services.AddSingleton(_ => new NetworkClassifier(options.InternalCidrs));

        services.AddScoped(sp => MirsaadPipeline.Create(
            sp.GetRequiredService<Data.MirsaadDbContext>(),
            options,
            sp.GetRequiredService<IClock>(),
            sp.GetRequiredService<Domain.Detection.ILiveNotifier>()));

        services.AddScoped(sp => sp.GetRequiredService<MirsaadPipeline>().Ingestion);
        services.AddScoped(sp => sp.GetRequiredService<MirsaadPipeline>().Playbooks);
        services.AddScoped(sp => sp.GetRequiredService<MirsaadPipeline>().Recognizer);
        services.AddScoped<IHitHistory, EfHitHistory>();
        services.AddScoped<IReplayGuard, EfReplayGuard>();
        services.AddScoped<CaseSealer>();
        services.AddScoped<DemoDataSeeder>();

        return services;
    }
}
