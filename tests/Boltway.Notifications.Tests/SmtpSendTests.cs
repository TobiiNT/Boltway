using Boltway.Notifications.Smtp;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;

namespace Boltway.Notifications.Tests;

/// <summary>
/// What goes over the wire, against a mail server inside the test process.
/// </summary>
/// <remarks>
/// <para>
/// Two tests, and they prove different things. <see cref="The_sender_delivers_a_message"/> runs
/// <see cref="SmtpNotificationSender"/> itself, so it covers the call MailKit 5 changed
/// (<c>SendAsync</c> takes a send request now), on a connection with no TLS. The STARTTLS test
/// below it runs MailKit's own client.
/// </para>
/// <para>
/// <b>Why STARTTLS does not go through the sender.</b> The sender builds its own client and has no
/// way to say which certificate to trust, and that is correct for a library that holds an SMTP
/// password: a hook that accepted any certificate would be the first thing to copy into a
/// deployment. A self-signed test server cannot be reached through it. So the STARTTLS test says
/// what MailKit 5 does against this server, not what <c>SmtpNotificationSender</c> does against a
/// provider.
/// </para>
/// </remarks>
public sealed class SmtpSendTests
{
    /// <summary>
    /// The sender connects, says who it is and who the mail is for, sends the message and quits.
    /// </summary>
    [Fact]
    public async Task The_sender_delivers_a_message()
    {
        await using var server = new FakeSmtpServer(offerStartTls: false);
        var options = new SmtpNotificationOptions
        {
            Host = "127.0.0.1",
            Port = server.Port,
            Security = SmtpSecurity.None,
            From = "hello@example.com",
            FromName = "Boltway",
        };

        await new SmtpNotificationSender(options, new DefaultNotificationRenderer()).SendAsync(
            new PasswordChanged(DateTimeOffset.UtcNow, 0) { To = "someone@example.com", Handle = "ada" },
            CancellationToken.None);

        Assert.Contains(server.Commands, c => c.StartsWith("MAIL FROM:<hello@example.com>", StringComparison.Ordinal));
        Assert.Contains(server.Commands, c => c.StartsWith("RCPT TO:<someone@example.com>", StringComparison.Ordinal));
        Assert.Equal("QUIT", server.Commands[^1]);
        Assert.NotNull(server.Data);
        Assert.Contains("To: someone@example.com", server.Data);
        Assert.Contains("Subject:", server.Data);
    }

    /// <summary>
    /// STARTTLS: the credential is sent only after the upgrade, and the client asks again what the
    /// server offers before it uses it.
    /// </summary>
    /// <remarks>
    /// MailKit 5's notes say SMTP now requires a fresh capability exchange after STARTTLS, which
    /// RFC 3207 already asks for. This pins the order against a server that refuses to offer AUTH
    /// until the socket is encrypted: EHLO, STARTTLS, a second EHLO, then AUTH. It is not known
    /// to fail on MailKit 4.x, so it records what 5.1.0 does and does not show what changed. It does
    /// not show how a real provider reacts, and the certificate is accepted by a callback this test
    /// supplies.
    /// </remarks>
    [Fact]
    public async Task Starttls_upgrades_before_the_credential_and_asks_again_after()
    {
        await using var server = new FakeSmtpServer(offerStartTls: true);
        using var message = new MimeMessage { Subject = "test", Body = new TextPart("plain") { Text = "hello" } };
        message.From.Add(new MailboxAddress("Boltway", "hello@example.com"));
        message.To.Add(MailboxAddress.Parse("someone@example.com"));

        // Trusts exactly the certificate this server made, so the test does not teach a client to
        // accept any certificate.
        using (var client = new SmtpClient
        {
            ServerCertificateValidationCallback = (_, certificate, _, _) =>
                certificate?.GetCertHashString() == server.CertificateHash,
        })
        {
            await client.ConnectAsync("127.0.0.1", server.Port, SecureSocketOptions.StartTls);
            await client.AuthenticateAsync("user", "secret");
            await client.SendAsync(new SmtpSendRequest(message));
            await client.DisconnectAsync(quit: true);
        }

        var verbs = server.Commands.Select(c => c.Split(' ', 2)[0].ToUpperInvariant()).ToArray();

        Assert.Equal(["EHLO", "STARTTLS", "EHLO", "AUTH"], verbs.Take(4));

        // Both hold by construction while the order above does: the server offers AUTH only after
        // TLS, and the client asks for its capabilities before it uses any. They are here so that
        // a change to the server that stops enforcing either fails loudly rather than quietly.
        Assert.False(server.AuthSeenBeforeTls);
        Assert.False(server.TransactionBeforeFreshEhlo);
        Assert.Contains("Subject: test", server.Data);
    }
}
