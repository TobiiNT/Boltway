using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Boltway.Broker.Secrets;

/// <summary>
/// The one type that may hold a secret's value. S-77.
/// </summary>
/// <remarks>
/// <para>
/// <b>Every way a value usually leaves a process prints the redaction instead.</b>
/// <see cref="ToString()"/>, string formatting and interpolation, a structured log property, an
/// exception message built from it, JSON serialization and the debugger all see
/// <see cref="Redacted"/>. There is no implicit conversion to <see cref="string"/>, so a secret
/// cannot slide into a string-typed parameter without somebody writing <see cref="Reveal"/>.
/// </para>
/// <para>
/// <b><see cref="Reveal"/> is the one way out, and who may call it is a list in a test.</b>
/// <c>BrokerRuleTests.Only_the_named_types_reveal_a_secret</c> reads the compiled IL of every
/// shipped assembly and fails on any caller not on its allow-list. The list names one type, the
/// signer of the GitHub App's JWT, with the argument for it; adding another is adding one line
/// there, made by somebody who read why. Reflection is not something an IL scan can see, and
/// nothing here uses it.
/// </para>
/// <para>
/// A class rather than a record, because a record generates a <see cref="ToString()"/> that prints
/// its members and value equality that compares them, and both would be ways to learn the value
/// without calling <see cref="Reveal"/>.
/// </para>
/// </remarks>
[DebuggerDisplay("[redacted]")]
[JsonConverter(typeof(SecretValueJsonConverter))]
public sealed class SecretValue : IFormattable
{
    /// <summary>What every printed form of a secret says.</summary>
    public const string Redacted = "[redacted]";

    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    private readonly string _value;

    /// <summary>Hold a secret.</summary>
    /// <param name="value">The value. Not empty.</param>
    /// <exception cref="ArgumentException"><paramref name="value"/> is empty. The message does not repeat it.</exception>
    public SecretValue(string value)
    {
        ArgumentNullException.ThrowIfNull(value);

        if (value.Length == 0)
        {
            throw new ArgumentException("A secret value is empty.", nameof(value));
        }

        _value = value;
    }

    /// <summary>The value itself. Callable only from the types the architecture test allows.</summary>
    /// <returns>The secret.</returns>
    public string Reveal() => _value;

    /// <summary>The redaction, never the value.</summary>
    /// <returns><see cref="Redacted"/>.</returns>
    public override string ToString() => Redacted;

    /// <summary>The redaction, whatever the format.</summary>
    /// <param name="format">Ignored.</param>
    /// <param name="formatProvider">Ignored.</param>
    /// <returns><see cref="Redacted"/>.</returns>
    public string ToString(string? format, IFormatProvider? formatProvider) => Redacted;
}

/// <summary>
/// Writes the redaction and refuses to read. A secret reaches this process from a secret source,
/// never from a JSON body somebody posted.
/// </summary>
internal sealed class SecretValueJsonConverter : JsonConverter<SecretValue>
{
    public override SecretValue Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        throw new JsonException("A secret value is never read from JSON.");

    public override void Write(Utf8JsonWriter writer, SecretValue value, JsonSerializerOptions options)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteStringValue(SecretValue.Redacted);
    }
}
