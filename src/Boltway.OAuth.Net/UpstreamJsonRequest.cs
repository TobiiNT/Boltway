namespace Boltway.OAuth.Net;

/// <summary>
/// A JSON POST to an operator-configured API endpoint, carrying a bearer credential of this
/// process's: an upstream that mints credentials, such as a GitHub App's installation token endpoint.
/// </summary>
/// <remarks>
/// <para>
/// A class rather than a record, for the reason <see cref="UpstreamFormRequest"/> is: a record
/// synthesizes a <see cref="object.ToString"/> that renders every member, and this one holds a
/// credential.
/// </para>
/// <para>
/// <b>The credential has one place, <see cref="BearerToken"/>, and no other header may carry
/// one.</b> <see cref="Headers"/> refuses <c>Authorization</c>, and the headers this client writes
/// itself (<c>Accept</c>, <c>Content-Type</c>, <c>Content-Length</c>, <c>Host</c>), so a caller cannot
/// put a credential where the transport writes it as a plain string, or override what the transport
/// has to control.
/// </para>
/// </remarks>
public sealed class UpstreamJsonRequest
{
    /// <summary>Construct.</summary>
    /// <param name="url">The endpoint. Configured by the operator, never taken from a request.</param>
    /// <param name="purpose">What it is for.</param>
    /// <param name="body">The UTF-8 JSON body, sent as it is.</param>
    public UpstreamJsonRequest(AbsoluteHttpsUrl url, FetchPurpose purpose, ReadOnlyMemory<byte> body)
    {
        Url = url;
        Purpose = purpose;
        Body = body;
    }

    /// <summary>The endpoint.</summary>
    public AbsoluteHttpsUrl Url { get; }

    /// <summary>What it is for.</summary>
    public FetchPurpose Purpose { get; }

    /// <summary>The JSON body, sent as <c>application/json</c>.</summary>
    public ReadOnlyMemory<byte> Body { get; }

    /// <summary>Sent as <c>Authorization: Bearer</c>, and readable only by the client that writes it.</summary>
    public required UpstreamClientSecret BearerToken { get; init; }

    /// <summary>The <c>Accept</c> header. <c>application/json</c> unless the API names its own media type.</summary>
    public string Accept { get; init; } = "application/json";

    /// <summary>Further headers, none of them a credential. See the remarks for what is refused.</summary>
    public IReadOnlyList<KeyValuePair<string, string>> Headers { get; init; } = [];

    /// <summary>
    /// The one status that is success, and the only one whose body is read. Any other status is a
    /// <see cref="FetchOutcome.NotOk"/> carrying the status alone. A 2xx; 200 unless set.
    /// </summary>
    public int ExpectedStatus { get; init; } = 200;

    /// <summary>Cap on bytes read. <see cref="UpstreamEndpointClient.TokenResponseByteCap"/> unless set.</summary>
    public int MaxBytes { get; init; }

    /// <summary>Total budget, or the client's default.</summary>
    public TimeSpan? Timeout { get; init; }
}

/// <summary>
/// POSTs JSON to an operator-configured API with a bearer credential.
/// </summary>
/// <remarks>
/// A separate interface from <see cref="IUpstreamEndpointClient"/> rather than a member added to it,
/// because adding a member to a public interface breaks every implementation a consumer wrote.
/// <see cref="UpstreamEndpointClient"/> implements both, and is the only implementation outside a
/// test for the reason that interface's remarks give.
/// </remarks>
public interface IUpstreamJsonClient
{
    /// <summary>POST a JSON body with a bearer credential, or explain why not.</summary>
    /// <param name="request">The request.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    /// <returns>
    /// <see cref="FetchOutcome.Ok"/> only for <see cref="UpstreamJsonRequest.ExpectedStatus"/>; any
    /// other outcome carries nothing from the response body.
    /// </returns>
    /// <exception cref="ArgumentException">
    /// A header the request may not set, or an expected status that is not a 2xx. The message names
    /// the header, never a value.
    /// </exception>
    Task<FetchOutcome> PostJsonAsync(UpstreamJsonRequest request, CancellationToken cancellationToken);
}
