using System.Text;

namespace Boltway.Broker.Secrets;

/// <summary>Where a <see cref="FileSecretSource"/> reads from.</summary>
public sealed class FileSecretSourceOptions
{
    /// <summary>
    /// The directory holding one file per secret, named by the secret's id: <c>/run/secrets</c> in
    /// the manner of Docker and Compose secrets, or wherever the deployment mounts them. Required, and
    /// it must exist when the source is built. A relative path is resolved once, against the working
    /// directory at that moment.
    /// </summary>
    public string? Directory { get; set; }
}

/// <summary>
/// A secret could not be read. The message names the id and the directory and never the value.
/// </summary>
/// <remarks>
/// <see cref="Exception.InnerException"/> is set only where the runtime's own message is built from
/// the path rather than from the file's content (a missing file, a denied open). Where the runtime
/// would quote the content, as a decoding error quotes the bytes it could not translate, the inner
/// exception is left off on purpose (S-77).
/// </remarks>
public sealed class SecretSourceException : Exception
{
    /// <summary>Report a failed read.</summary>
    /// <param name="secretId">The id asked for. Safe to log.</param>
    /// <param name="message">What failed, naming the id and where it was looked for.</param>
    /// <param name="innerException">The runtime's failure, only when its message carries no content.</param>
    public SecretSourceException(string secretId, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        SecretId = secretId;
    }

    /// <summary>The id that was asked for.</summary>
    public string SecretId { get; }
}

/// <summary>
/// Reads each secret from a file in one directory, named by the secret's id. The source the broker
/// host registers; the library registers none (<see cref="ISecretSource"/> says why).
/// </summary>
/// <remarks>
/// <para>
/// <b>Why a file.</b> The owner's decision of 2026-12-04, decision record section 4.4: the vendor
/// SDK the design first named does not load on the hosts' Alpine image and is not under an
/// open-source licence. A mounted file keeps the trust root where it was, since the vendor's access
/// token would itself have been a file or a variable on the same host; what it gives up is the
/// store's audit trail and rotation, which become the deployment's.
/// </para>
/// <para>
/// <b>An id is a file name and nothing more.</b> It is refused when it is empty, contains <c>/</c>,
/// <c>\</c> or <c>:</c>, starts with <c>.</c>, or contains <c>..</c> or <c>*</c>. The separators keep
/// it in the directory; a leading dot keeps it off hidden entries, which is where Kubernetes keeps the
/// timestamped directories its secret links point into; <c>:</c> is a drive or an alternate data
/// stream on Windows; <c>*</c> is refused because nothing the broker reads is a pattern (S-75). After
/// those checks the joined path is resolved and compared with the directory as well, so a rule above
/// that misses a case still cannot read outside it. The id comes from the deployment's configuration
/// rather than from a client, so this is a guard against a mistake rather than against an attacker,
/// and is held to the same standard anyway.
/// </para>
/// <para>
/// <b>Read on every call, with no cache.</b> A cache would need a lifetime, and S-76 forbids serving a
/// value past it, so its only gain would be skipping a read of a few kilobytes from a local file,
/// before an HTTPS call upstream that costs far more. Without one, a file replaced in place is used
/// from the next call, and a file removed is a refusal from the next call.
/// </para>
/// <para>
/// <b>On Unix, a file anyone but its owner can read or write is refused</b>, by its mode as read from
/// the opened handle, so the file checked is the file read. Group and others must have no permission
/// at all: readable leaks the key to another account, and writable lets another account choose it.
/// This is cheap insurance against a deploy that wrote the file <c>0644</c>, and it is the reason a
/// deployment sets the mode explicitly: Docker Swarm and Kubernetes both default a mounted secret to a
/// world-readable mode, by their documentation (not measured here), and both take a mode option.
/// Links are followed, because Kubernetes mounts every secret as one, and the mode checked is the
/// target's. <b>On Windows the check is skipped</b>, because access there is an ACL rather than mode
/// bits and reading one correctly is a different and larger piece of work; a Windows deployment
/// relies on the directory's ACL alone, and nothing here says otherwise.
/// </para>
/// <para>
/// <b>The value is the file's content, strict UTF-8, less exactly one trailing newline</b>
/// (<c>\n</c> or <c>\r\n</c>). PEM files end with one, and <c>echo</c> and most editors add one, so
/// a token written that way would otherwise carry a newline into an upstream header. One and not all:
/// some tools add a second, and every PEM reader tolerates it, while a value whose trailing whitespace
/// matters keeps everything but the one newline a file conventionally ends with. A byte-order mark is
/// dropped. A file that is empty after that, or not valid UTF-8, is refused.
/// </para>
/// </remarks>
public sealed class FileSecretSource : ISecretSource
{
    /// <summary>Strict, so a binary file is a refusal rather than a value full of replacement characters.</summary>
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private const UnixFileMode GroupOrOthers =
        UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
        | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    private readonly string _directory;

    /// <summary>A source over one directory.</summary>
    /// <param name="options">Where the files are.</param>
    /// <exception cref="ArgumentException">Anything <see cref="Check"/> reports, all of it in one message.</exception>
    public FileSecretSource(FileSecretSourceOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var problems = Check(options);

        if (problems.Count > 0)
        {
            throw new ArgumentException(string.Join(" ", problems), nameof(options));
        }

        _directory = Path.GetFullPath(options.Directory!);
    }

    /// <summary>
    /// Every problem with these options, without building a source: what a host adds to its
    /// all-at-once startup report (S-83).
    /// </summary>
    /// <param name="options">The options.</param>
    /// <returns>Every problem, each a sentence. Empty when a source can be built.</returns>
    /// <remarks>
    /// Whether each secret's file exists is not checked here: a file is read when a mint needs it,
    /// and a missing one is a refusal naming it then. The directory is what a mistyped setting or a
    /// mount that did not happen gets wrong, and that is what a deploy should stop on.
    /// </remarks>
    public static IReadOnlyList<string> Check(FileSecretSourceOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (string.IsNullOrEmpty(options.Directory))
        {
            return ["missing. It names the directory holding one file per secret."];
        }

        if (!System.IO.Directory.Exists(options.Directory))
        {
            return [File.Exists(options.Directory)
                ? $"'{options.Directory}' is a file, not a directory."
                : $"the directory '{options.Directory}' does not exist."];
        }

        return [];
    }

    /// <inheritdoc />
    /// <exception cref="SecretSourceException">
    /// The id is refused, or the file is missing, unreadable, open to group or others, not UTF-8, or
    /// empty. The message names the id and the directory, never the content.
    /// </exception>
    public async Task<SecretValue> GetAsync(string secretId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(secretId);

        var path = Resolve(secretId);

        Microsoft.Win32.SafeHandles.SafeFileHandle handle;

        try
        {
            handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read, FileOptions.Asynchronous);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // The runtime's message here is about the path ("could not find file", "access denied"),
            // which an operator needs, and never about content, because nothing was read.
            throw new SecretSourceException(secretId, $"The secret '{secretId}' could not be opened in '{_directory}': {e.Message}", e);
        }

        using (handle)
        {
            if (!OperatingSystem.IsWindows())
            {
                // From the handle, not the path: the file whose mode is checked is the file that is read,
                // whatever replaces the name in between.
                var mode = File.GetUnixFileMode(handle);

                if ((mode & GroupOrOthers) != 0)
                {
                    throw new SecretSourceException(
                        secretId,
                        $"The secret '{secretId}' in '{_directory}' is refused: its mode is {Octal(mode)}, which gives "
                        + "its group or other users access. Make it readable by its owner only (0400 or 0600).");
                }
            }

            string content;

            try
            {
                await using var stream = new FileStream(handle, FileAccess.Read, bufferSize: 4096, isAsync: true);
                using var reader = new StreamReader(stream, StrictUtf8, detectEncodingFromByteOrderMarks: false);
                content = await reader.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (DecoderFallbackException)
            {
                // No inner exception: its message quotes the bytes it could not decode, and those are
                // the secret's.
                throw new SecretSourceException(secretId, $"The secret '{secretId}' in '{_directory}' is refused: it is not valid UTF-8.");
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // Reading a directory lands here; so does a device error. Both messages are about the
                // handle, and the content never reached a buffer that an exception could quote.
                throw new SecretSourceException(secretId, $"The secret '{secretId}' in '{_directory}' could not be read: {e.Message}", e);
            }

            var value = TrimOneNewline(content.StartsWith('﻿') ? content[1..] : content);

            if (value.Length == 0)
            {
                throw new SecretSourceException(secretId, $"The secret '{secretId}' in '{_directory}' is refused: it is empty.");
            }

            return new SecretValue(value);
        }
    }

    /// <summary>
    /// Why an id is not a file name this source reads, or <see langword="null"/> when it is one. What
    /// a host checks a configured id with at startup, so a bad one is reported with every other
    /// problem rather than at the first read.
    /// </summary>
    /// <param name="secretId">The id.</param>
    /// <returns>The reason, as a clause, or <see langword="null"/>.</returns>
    public static string? CheckId(string secretId)
    {
        ArgumentNullException.ThrowIfNull(secretId);

        return secretId switch
        {
            "" => "it is empty",
            _ when secretId.IndexOfAny(['/', '\\', ':', '\0']) >= 0 => "it contains a path separator, ':' or NUL",
            _ when secretId.StartsWith('.') => "it starts with '.'",
            _ when secretId.Contains("..", StringComparison.Ordinal) => "it contains '..'",
            _ when secretId.Contains('*', StringComparison.Ordinal) => "it contains '*', and nothing here is a pattern",
            _ => null,
        };
    }

    /// <summary>The file an id names, or a refusal saying why the id is not a file name.</summary>
    private string Resolve(string secretId)
    {
        var refusal = CheckId(secretId);

        if (refusal is null)
        {
            var path = Path.GetFullPath(Path.Join(_directory, secretId));

            // The second wall. Every case above already keeps the id in the directory; this holds if
            // one of them is ever loosened, or a platform resolves a name in a way none of them saw.
            if (string.Equals(Path.GetDirectoryName(path), Path.TrimEndingDirectorySeparator(_directory), StringComparison.Ordinal))
            {
                return path;
            }

            refusal = "it does not name a file directly inside the directory";
        }

        throw new SecretSourceException(secretId, $"The secret id '{secretId}' is refused: {refusal}. An id is a file name in '{_directory}'.");
    }

    private static string TrimOneNewline(string content) =>
        content.EndsWith("\r\n", StringComparison.Ordinal) ? content[..^2]
        : content.EndsWith('\n') ? content[..^1]
        : content;

    private static string Octal(UnixFileMode mode) =>
        "0" + Convert.ToString((int)mode & 0b111_111_111, 8).PadLeft(3, '0');
}
