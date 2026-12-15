using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Boltway.Notifications.Tests;

/// <summary>
/// A mail server inside the test process, as small as the conversation needs.
/// </summary>
/// <remarks>
/// <para>
/// It accepts exactly one connection, records the command lines the client sends outside the message
/// body (QUIT included), and keeps the body. With <c>offerStartTls</c> it advertises STARTTLS, upgrades the socket
/// with a self-signed certificate, and offers AUTH only on the upgraded connection, as a server that
/// requires TLS before it takes a credential does.
/// </para>
/// <para>
/// <b>What it is evidence of, and what it is not.</b> It shows what a client says to a server that
/// speaks this much SMTP. It is not a real provider, it does not check a message the way one does,
/// and it was written by the author of the code under test, so a behaviour both of them
/// misunderstand would pass.
/// </para>
/// </remarks>
internal sealed class FakeSmtpServer : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly bool _offerStartTls;
    private readonly X509Certificate2? _certificate;
    private readonly Task _serving;
    private readonly List<string> _commands = [];

    /// <summary>Starts listening on a free loopback port.</summary>
    public FakeSmtpServer(bool offerStartTls)
    {
        _offerStartTls = offerStartTls;

        if (offerStartTls)
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var selfSigned = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            _certificate = X509CertificateLoader.LoadPkcs12(selfSigned.Export(X509ContentType.Pfx), password: null);
        }

        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _serving = ServeAsync();
    }

    /// <summary>The port to connect to.</summary>
    public int Port { get; }

    /// <summary>The hash of the certificate the server presents, for a client that trusts exactly it.</summary>
    public string? CertificateHash => _certificate?.GetCertHashString();

    /// <summary>
    /// Every command line the client sent outside the message body, in order. The continuation line
    /// of an AUTH exchange is not one.
    /// </summary>
    public IReadOnlyList<string> Commands
    {
        get
        {
            lock (_commands)
            {
                return [.. _commands];
            }
        }
    }

    /// <summary>The message as received, or null when no DATA arrived.</summary>
    public string? Data { get; private set; }

    /// <summary>True when the client sent AUTH on a connection that was not yet TLS.</summary>
    public bool AuthSeenBeforeTls { get; private set; }

    /// <summary>True when the client sent MAIL, RCPT or DATA straight after TLS, with no new EHLO.</summary>
    public bool TransactionBeforeFreshEhlo { get; private set; }

    /// <summary>Waits for the conversation to end, then stops listening.</summary>
    public async ValueTask DisposeAsync()
    {
        _listener.Stop();

        try
        {
            await _serving.WaitAsync(TimeSpan.FromSeconds(5));
        }
        catch (Exception ex) when (ex is TimeoutException or ObjectDisposedException or IOException or SocketException)
        {
            // The listener was stopped under it, which is how a test that did not connect ends. A
            // timeout lands here too, when a client connected and never finished; the assertions
            // have run by then, inside the test's scope, and failed on what is missing.
        }

        _certificate?.Dispose();
    }

    private async Task ServeAsync()
    {
        using var client = await _listener.AcceptTcpClientAsync();
        Stream stream = client.GetStream();
        var tls = false;
        var ehloSinceTls = true;

        var reader = new StreamReader(stream, Encoding.UTF8);
        var writer = new StreamWriter(stream, new UTF8Encoding(false)) { NewLine = "\r\n", AutoFlush = true };

        await writer.WriteLineAsync("220 fake.example ESMTP");

        while (await reader.ReadLineAsync() is { } line)
        {
            lock (_commands)
            {
                _commands.Add(line);
            }

            var verb = line.Split(' ', 2)[0].ToUpperInvariant();

            switch (verb)
            {
                case "EHLO":
                case "HELO":
                    ehloSinceTls = true;
                    await writer.WriteLineAsync("250-fake.example");

                    if (_offerStartTls && !tls)
                    {
                        await writer.WriteLineAsync("250-STARTTLS");
                    }

                    if (tls || !_offerStartTls)
                    {
                        await writer.WriteLineAsync("250-AUTH PLAIN");
                    }

                    await writer.WriteLineAsync("250 8BITMIME");
                    break;

                case "STARTTLS" when _offerStartTls && !tls:
                    await writer.WriteLineAsync("220 Ready to start TLS");
                    var ssl = new SslStream(stream);
                    await ssl.AuthenticateAsServerAsync(_certificate!);
                    stream = ssl;
                    reader = new StreamReader(stream, Encoding.UTF8);
                    writer = new StreamWriter(stream, new UTF8Encoding(false)) { NewLine = "\r\n", AutoFlush = true };
                    tls = true;
                    ehloSinceTls = false;
                    break;

                case "AUTH":
                    // PLAIN only: LOGIN would need a second 334 round, which this does not answer.
                    AuthSeenBeforeTls |= _offerStartTls && !tls;

                    if (line.Split(' ').Length < 3)
                    {
                        await writer.WriteLineAsync("334 ");
                        await reader.ReadLineAsync();
                    }

                    await writer.WriteLineAsync("235 2.7.0 Authenticated");
                    break;

                case "MAIL":
                case "RCPT":
                    TransactionBeforeFreshEhlo |= !ehloSinceTls;
                    await writer.WriteLineAsync("250 OK");
                    break;

                case "DATA":
                    TransactionBeforeFreshEhlo |= !ehloSinceTls;
                    await writer.WriteLineAsync("354 End data with <CR><LF>.<CR><LF>");
                    var body = new StringBuilder();

                    while (await reader.ReadLineAsync() is { } bodyLine && bodyLine != ".")
                    {
                        body.AppendLine(bodyLine);
                    }

                    Data = body.ToString();
                    await writer.WriteLineAsync("250 2.0.0 Queued");
                    break;

                case "QUIT":
                    await writer.WriteLineAsync("221 Bye");
                    return;

                default:
                    await writer.WriteLineAsync("502 Not implemented");
                    break;
            }
        }
    }
}
