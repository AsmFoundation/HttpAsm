using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Options;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// Makes the server's options out of what the app says of Kestrel's: its callbacks for <see cref="KestrelServerOptions"/> run on the very object that the server goes by. The first of the callbacks for
/// <see cref="HttpAsmServerOptions"/>, so what an app says in <c>UseHttpAsm</c> comes behind it and counts.
/// </summary>
/// <remarks>It does what .NET's own factory of options does, and in its order: configure, configure afterwards, validate. Its own, for .NET's makes a new object, and between two callbacks somebody has to look
/// after the watch over the endpoints (<see cref="EndpointWatch.Settle"/>).</remarks>
/// <param name="services">The app's services, which Kestrel's options hand to the app's callbacks.</param>
/// <param name="setups">The app's callbacks for Kestrel's options, and Kestrel's own.</param>
/// <param name="afterwards">Those that run behind all of them.</param>
/// <param name="validations">Those that say whether the outcome will do.</param>
internal sealed class HttpAsmServerOptionsSetup(
    IServiceProvider services,
    IEnumerable<IConfigureOptions<KestrelServerOptions>> setups,
    IEnumerable<IPostConfigureOptions<KestrelServerOptions>> afterwards,
    IEnumerable<IValidateOptions<KestrelServerOptions>> validations) : IConfigureOptions<HttpAsmServerOptions>
{
    /// <summary>Runs the app's callbacks for Kestrel's options.</summary>
    /// <param name="options">The server's options, new.</param>
    /// <exception cref="OptionsValidationException">A validation of the app's failed.</exception>
    /// <exception cref="Exception">Whatever a callback throws, as on Kestrel: a certificate that cannot be read, say.</exception>
    public void Configure(HttpAsmServerOptions options)
    {
        options.ApplicationServices = options.Watch.Https.Services(services);       // (Kestrel's own setup puts the app's there too; the watch needs them from the first callback on)
        string name = Options.DefaultName;
        foreach (IConfigureOptions<KestrelServerOptions> setup in setups)
        {
            if (setup is IConfigureNamedOptions<KestrelServerOptions> named)
                named.Configure(name, options);
            else
                setup.Configure(options);
            options.Watch.Settle();
        }
        foreach (IPostConfigureOptions<KestrelServerOptions> setup in afterwards)
        {
            setup.PostConfigure(name, options);
            options.Watch.Settle();
        }
        List<string>? failures = null;
        foreach (IValidateOptions<KestrelServerOptions> validation in validations)
            if (validation.Validate(name, options) is { Failed: true } failed)
                (failures ??= []).AddRange(failed.Failures);
        if (failures is not null)
            throw new OptionsValidationException(name, typeof(KestrelServerOptions), failures);
    }
}
