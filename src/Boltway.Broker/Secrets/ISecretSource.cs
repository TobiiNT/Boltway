namespace Boltway.Broker.Secrets;

/// <summary>
/// Where the broker reads the long-lived secrets it mints from. A seam with no default: a host
/// registers one before <c>AddBoltwayBroker</c>, or the broker does not start (S-83).
/// </summary>
/// <remarks>
/// <para>
/// <b>No default, on purpose.</b> Every default a library could ship is wrong for a broker: an
/// in-memory source has nothing in it, an environment-variable source puts the long-lived secret
/// where every child process, every crash dump and anything that can read the process's environment
/// sees it, and even <see cref="FileSecretSource"/>, which ships here, needs a directory that only
/// the deployment can name. A broker that started without a
/// source would refuse every mint at the first request and look healthy to a probe until then, so
/// the missing source is reported at startup, in the same list as every other configuration problem
/// (<c>docs/decisions/credential-broker-2026-12.md</c> section 4.4). The broker host registers a
/// <see cref="FileSecretSource"/> from its <c>SECRET_DIRECTORY</c> setting.
/// </para>
/// <para>
/// <b>What an implementation owes (S-76, S-77):</b>
/// </para>
/// <list type="bullet">
/// <item>A read that fails throws. It never answers a value it is not sure is current: no empty
/// value, no placeholder, and no cached value past the lifetime the implementation was configured
/// with. The broker turns any exception from here into a refusal.</item>
/// <item>The secret's id may appear in a log line or an exception message, because an operator needs
/// it to find what failed. The value never does, and <see cref="SecretValue"/> is what keeps it out:
/// construct one from the value as soon as it is read and hold nothing else.</item>
/// <item>Ids compare ordinally on the raw string, like every other name the broker reads (S-75).</item>
/// </list>
/// <para>
/// <b>Not consumed yet.</b> Nothing in the broker reads a secret until the mint path exists. The seam
/// and its first implementation are here first so the startup check, and the shape a source must
/// have, are settled before the code that depends on them.
/// </para>
/// </remarks>
public interface ISecretSource
{
    /// <summary>Read one secret.</summary>
    /// <param name="secretId">The id the source knows the secret by. Not a value; safe to log.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <returns>The current value.</returns>
    /// <exception cref="Exception">Any failure. The message may name <paramref name="secretId"/> and never the value.</exception>
    Task<SecretValue> GetAsync(string secretId, CancellationToken cancellationToken);
}
