using System.Globalization;
using Boltway.Broker.Approvals;

namespace Boltway.Broker.Host;

/// <summary>
/// The host's passkey commands (S-81): the only way a person's first passkey comes to exist.
/// </summary>
/// <remarks>
/// <list type="table">
/// <item><term><c>enrol-passkey &lt;subject&gt;</c></term><description>
/// Make a one-time enrolment link for the person whose <c>sub</c> at the authorization server is
/// <c>subject</c>, valid for fifteen minutes, and print it. The person opens it, signs in as that
/// subject, and creates a passkey; the link then stops working.
/// </description></item>
/// <item><term><c>list-passkeys</c></term><description>Every enrolled passkey: its id, its person, when it was added.</description></item>
/// <item><term><c>remove-passkey &lt;id&gt;</c></term><description>Remove one, by the id <c>list-passkeys</c> printed.</description></item>
/// </list>
/// <para>
/// <b>On the host, on purpose.</b> A web page that enrolled a first passkey would let whoever holds
/// the person's session, a process acting as them included, enrol an authenticator of its own and
/// then approve its own requests. Running a command on the broker's host is a different privilege
/// from holding a session, which is the whole point: the operator who can run it is the operator who
/// can already edit the rule file. A later passkey needs one the person already has, on the page.
/// </para>
/// <para>
/// <b>The link carries the only copy of the code.</b> The file keeps its SHA-256, so the file alone
/// enrols nobody; the link, handed over, enrols one passkey for one subject, and the subject check
/// means a link that leaked to somebody else enrols nothing.
/// </para>
/// <para>
/// The commands read the same two variables the server does, <c>PASSKEY_FILE</c> and
/// <c>APPROVAL_ORIGIN</c>, and write the same file, which the running server reads on every
/// approval; nothing needs restarting.
/// </para>
/// </remarks>
public static class PasskeyCommands
{
    /// <summary>How long an enrolment link works.</summary>
    public static readonly TimeSpan InvitationLifetime = TimeSpan.FromMinutes(15);

    private static readonly string[] Verbs = ["enrol-passkey", "list-passkeys", "remove-passkey"];

    /// <summary>Whether the arguments name one of these commands.</summary>
    /// <param name="args">The process's arguments.</param>
    /// <returns><see langword="true"/> when the first argument is a command verb.</returns>
    public static bool IsCommand(string[] args) =>
        args is { Length: > 0 } && Verbs.Contains(args[0], StringComparer.Ordinal);

    /// <summary>Run a command.</summary>
    /// <param name="args">The verb and its argument.</param>
    /// <param name="configuration">Where <c>PASSKEY_FILE</c> and <c>APPROVAL_ORIGIN</c> come from.</param>
    /// <param name="output">Where the result goes.</param>
    /// <param name="error">Where a refusal goes.</param>
    /// <param name="time">The clock.</param>
    /// <returns>The exit code: 0 when it did what was asked, 1 when it refused, 2 for a usage mistake.</returns>
    public static async Task<int> RunAsync(string[] args, IConfiguration configuration, TextWriter output, TextWriter error, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        time ??= TimeProvider.System;

        var path = configuration[BrokerHost.PasskeyFile];

        if (FilePasskeyStore.Check(path) is { Count: > 0 } problems)
        {
            await error.WriteLineAsync($"{BrokerHost.PasskeyFile} {problems[0]}");
            return 1;
        }

        using var store = new FilePasskeyStore(path!, time);

        switch (args)
        {
            case ["enrol-passkey", var subject] when subject.Length > 0:
            {
                var origin = configuration[BrokerHost.ApprovalOrigin];

                if (string.IsNullOrEmpty(origin))
                {
                    await error.WriteLineAsync($"{BrokerHost.ApprovalOrigin} is not set, so there is no page to send the person to.");
                    return 1;
                }

                var expiresAt = time.GetUtcNow() + InvitationLifetime;
                var (invitation, code) = EnrolmentInvitation.Create(subject, expiresAt);
                await store.AddInvitationAsync(invitation, CancellationToken.None);

                await output.WriteLineAsync($"Enrolment link for {subject}, valid until {Utc(expiresAt)} UTC, usable once:");
                await output.WriteLineAsync($"{origin}{ApprovalOptions.EnrolmentPath}?invitation={code}");
                await output.WriteLineAsync("Hand it to that person only. It enrols a passkey for nobody else.");
                return 0;
            }

            case ["list-passkeys"]:
            {
                var all = await store.AllAsync(CancellationToken.None);

                foreach (var passkey in all.OrderBy(p => p.Subject, StringComparer.Ordinal).ThenBy(p => p.CreatedAt))
                {
                    await output.WriteLineAsync($"{passkey.CredentialId}\t{passkey.Subject}\t{Utc(passkey.CreatedAt)}");
                }

                await output.WriteLineAsync($"{all.Count} passkey(s).");
                return 0;
            }

            case ["remove-passkey", var id] when id.Length > 0:
                if (await store.RemoveAsync(id, CancellationToken.None))
                {
                    await output.WriteLineAsync($"Removed {id}.");
                    return 0;
                }

                await error.WriteLineAsync($"No passkey has the id {id}.");
                return 1;

            default:
                await error.WriteLineAsync("Usage: enrol-passkey <subject> | list-passkeys | remove-passkey <id>");
                return 2;
        }
    }

    private static string Utc(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture);
}
