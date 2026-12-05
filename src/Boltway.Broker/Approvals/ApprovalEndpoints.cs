using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Boltway.Broker.GitHub;
using Boltway.Broker.Rules;
using Boltway.Broker.WebAuthn;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Localization;

namespace Boltway.Broker.Approvals;

/// <summary>
/// The approval routes (S-80, S-81): the client's collection route, and the approver's pages and the
/// calls they make. Mapped only when approvals are configured, inside the group the emergency lock
/// guards (S-82).
/// </summary>
/// <remarks>
/// <list type="table">
/// <item><term><c>POST /v1/approvals/{id}/token</c></term><description>
/// The client that asked collects: <c>200</c> with the token, once; <c>202</c> while it waits. Behind
/// the bearer gate like the mint route.
/// </description></item>
/// <item><term><c>GET /approve/{id}</c></term><description>
/// The page. Sends the browser to sign in first, then shows exactly what is asked.
/// </description></item>
/// <item><term><c>POST /approve/{id}/options</c>, <c>POST /approve/{id}</c></term><description>
/// The challenge for this request, and the passkey assertion over it.
/// </description></item>
/// <item><term><c>GET /sign-in/callback</c></term><description>Where the authorization server returns the approver.</description></item>
/// <item><term><c>GET /passkeys/add</c>, <c>POST /passkeys/add/options</c>, <c>POST /passkeys/add/assert</c>, <c>POST /passkeys/add</c></term><description>
/// Adding a passkey: with one the person already has, or with an invitation from the host (S-81).
/// </description></item>
/// </list>
/// <para>
/// <b>The browser routes are anonymous at the bearer gate</b>, because a browser has no access token:
/// what they check instead is the approver's sign-in, and for every <c>POST</c> an <c>Origin</c>
/// header equal to the broker's own, so a page elsewhere cannot drive them with the approver's
/// cookies. The passkey assertion is the stronger half of that: nothing a page elsewhere can produce
/// carries this origin in signed client data.
/// </para>
/// </remarks>
internal static class ApprovalEndpoints
{
    internal const string CollectPath = "/v1/approvals/{id}/token";
    internal const string CallbackPath = "/sign-in/callback";
    internal const string PasskeysPath = ApprovalOptions.EnrolmentPath;

    private const int MaxBodyBytes = 64 * 1024;

    private static readonly JsonSerializerOptions Wire = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    /// <summary>Map the routes into the lock's group.</summary>
    internal static void Map(IEndpointRouteBuilder calls)
    {
        calls.MapPost(CollectPath, CollectAsync);

        var browser = calls.MapGroup(string.Empty).AllowAnonymous();

        browser.MapGet("/approve/{id}", ApprovePageAsync);
        browser.MapPost("/approve/{id}/options", ChallengeAsync);
        browser.MapPost("/approve/{id}", ApproveAsync);
        browser.MapGet(CallbackPath, CallbackAsync);
        browser.MapGet(PasskeysPath, PasskeysPageAsync);
        browser.MapPost(PasskeysPath + "/options", BeginEnrolmentAsync);
        browser.MapPost(PasskeysPath + "/assert", StepUpAsync);
        browser.MapPost(PasskeysPath, EnrolAsync);
    }

    // ---- The client ------------------------------------------------------------------------------

    private static async Task CollectAsync(HttpContext context, string id)
    {
        context.Response.Headers.CacheControl = "no-store";

        if (GitHubTokenIssuer.ClientIdOf(context) is not { } clientId)
        {
            await GitHubTokenEndpoint.RefuseAsync(context, BrokerRefusal.NoClientId);
            return;
        }

        var outcome = await context.RequestServices.GetRequiredService<GitHubTokenIssuer>()
            .CollectAsync(clientId, id, context.RequestAborted);

        await GitHubTokenEndpoint.WriteAsync(context, outcome);
    }

    /// <summary>The <c>202</c> a held request answers, on the mint route and on the collection route alike.</summary>
    internal static async Task WriteHeldAsync(HttpContext context, PendingApproval held)
    {
        var settings = context.RequestServices.GetRequiredService<ApprovalService>().Settings;

        context.Response.StatusCode = StatusCodes.Status202Accepted;
        context.Response.ContentType = "application/json";

        await using var writer = new Utf8JsonWriter(context.Response.Body);
        writer.WriteStartObject();
        writer.WriteString("approval_id", held.Id);
        writer.WriteString("status", "pending");
        writer.WriteString("approval_url", settings.ApprovalUrl(held.Id));
        writer.WriteString("expires_at", Utc(held.ExpiresAt));
        writer.WriteString("rule_id", held.RuleId);
        writer.WriteEndObject();
        await writer.FlushAsync(context.RequestAborted);
    }

    // ---- The approver ----------------------------------------------------------------------------

    private static async Task ApprovePageAsync(HttpContext context, string id)
    {
        if (!IsId(id))
        {
            await ProblemPageAsync(context, new BrokerRefusal(StatusCodes.Status404NotFound, "approval_unknown", "No approval has this id."));
            return;
        }

        var signIn = context.RequestServices.GetRequiredService<ApproverSignIn>();

        if (signIn.Session(context) is not { } session)
        {
            await signIn.Begin(context, "/approve/" + id).ExecuteAsync(context);
            return;
        }

        var (approval, refusal) = await context.RequestServices.GetRequiredService<ApprovalService>()
            .ForApproverAsync(id, session, context.RequestAborted);

        if (refusal is not null)
        {
            await ProblemPageAsync(context, refusal, session);
            return;
        }

        var text = Localizer(context);
        var repositories = string.Concat(approval!.Request.Repositories.Select(r => "<li><code>" + WebUtility.HtmlEncode(r) + "</code></li>"));
        var permissions = string.Concat(approval.Request.Permissions.Select(p =>
            "<li><code>" + WebUtility.HtmlEncode(p.Key) + "</code>: <code>" + PermissionLevels.Name(p.Value) + "</code></li>"));

        var body = new StringBuilder()
            .Append("<p>").Append(ApprovalText.Html(text, ApprovalText.ApproveAsking, Code(approval.ClientId), Code(approval.RuleId))).Append("</p>")
            .Append("<h2>").Append(ApprovalText.Html(text, ApprovalText.ApproveRepositories)).Append("</h2><ul>").Append(repositories).Append("</ul>")
            .Append("<h2>").Append(ApprovalText.Html(text, ApprovalText.ApprovePermissions)).Append("</h2><ul>").Append(permissions).Append("</ul>")
            .Append("<p>").Append(ApprovalText.Html(text, ApprovalText.ApproveExpires, WebUtility.HtmlEncode(Utc(approval.ExpiresAt)))).Append("</p>")
            .Append("<p>").Append(ApprovalText.Html(text, ApprovalText.ApproveWhatSigningMeans)).Append("</p>")
            .Append("<p><button id=\"go\" type=\"button\">").Append(ApprovalText.Html(text, ApprovalText.ApproveButton)).Append("</button></p>")
            .Append("<p id=\"status\" role=\"status\"></p>")
            .Append("<p><small>").Append(ApprovalText.Html(text, ApprovalText.SignedInAs, Code(session.Subject))).Append("</small></p>")
            .ToString();

        await PageAsync(
            context,
            StatusCodes.Status200OK,
            ApprovalText.Html(text, ApprovalText.ApproveTitle),
            body,
            Data(text, "approve", ApprovalText.ApproveDone) + $" data-path=\"/approve/{id}\"");
    }

    private static async Task ChallengeAsync(HttpContext context, string id)
    {
        if (await BrowserCallAsync(context) is not { } session)
        {
            return;
        }

        var (options, refusal) = await context.RequestServices.GetRequiredService<ApprovalService>()
            .ChallengeAsync(id, session, context.RequestAborted);

        await AnswerAsync(context, options, refusal);
    }

    private static async Task ApproveAsync(HttpContext context, string id)
    {
        if (await BrowserCallAsync(context) is not { } session)
        {
            return;
        }

        if (await ReadAsync<AssertionInput>(context) is not { } input)
        {
            return;
        }

        var refusal = await context.RequestServices.GetRequiredService<ApprovalService>()
            .ApproveAsync(id, session, input, context.RequestAborted);

        await AnswerAsync(context, refusal is null ? new { status = "approved" } : null, refusal);
    }

    private static async Task CallbackAsync(HttpContext context)
    {
        var (returnPath, refusal) = await context.RequestServices.GetRequiredService<ApproverSignIn>().CompleteAsync(context);

        if (refusal is not null)
        {
            await ProblemPageAsync(context, refusal);
            return;
        }

        context.Response.Headers.CacheControl = "no-store";
        context.Response.Redirect(returnPath!);
    }

    // ---- Passkeys (S-81) ---------------------------------------------------------------------------

    private static async Task PasskeysPageAsync(HttpContext context)
    {
        var invitation = context.Request.Query["invitation"].ToString();

        // A code is 32 random bytes, base64url; anything else is not one, and is not carried along.
        if (invitation.Length > 0 && (invitation.Length != 43 || !IsBase64Url(invitation)))
        {
            invitation = string.Empty;
        }

        var signIn = context.RequestServices.GetRequiredService<ApproverSignIn>();

        if (signIn.Session(context) is not { } session)
        {
            await signIn.Begin(context, PasskeysPath + (invitation.Length > 0 ? "?invitation=" + invitation : string.Empty)).ExecuteAsync(context);
            return;
        }

        var text = Localizer(context);

        var body = new StringBuilder()
            .Append("<p>").Append(ApprovalText.Html(text, ApprovalText.PasskeysIntro)).Append("</p>")
            .Append("<p><button id=\"go\" type=\"button\">").Append(ApprovalText.Html(text, ApprovalText.PasskeysButton)).Append("</button></p>")
            .Append("<p id=\"status\" role=\"status\"></p>")
            .Append("<p><small>").Append(ApprovalText.Html(text, ApprovalText.SignedInAs, Code(session.Subject))).Append("</small></p>")
            .ToString();

        await PageAsync(
            context,
            StatusCodes.Status200OK,
            ApprovalText.Html(text, ApprovalText.PasskeysTitle),
            body,
            Data(text, "enrol", ApprovalText.PasskeysDone) + $" data-invitation=\"{invitation}\"");
    }

    private static async Task BeginEnrolmentAsync(HttpContext context)
    {
        if (await BrowserCallAsync(context) is not { } session)
        {
            return;
        }

        if (await ReadAsync<EnrolmentStart>(context) is not { } start)
        {
            return;
        }

        var (step, options, refusal) = await context.RequestServices.GetRequiredService<ApprovalService>()
            .BeginEnrolmentAsync(session, start.Invitation, context.RequestAborted);

        await AnswerAsync(context, refusal is null ? new { step, options } : null, refusal);
    }

    private static async Task StepUpAsync(HttpContext context)
    {
        if (await BrowserCallAsync(context) is not { } session)
        {
            return;
        }

        if (await ReadAsync<AssertionInput>(context) is not { } input)
        {
            return;
        }

        var (options, refusal) = await context.RequestServices.GetRequiredService<ApprovalService>()
            .StepUpAsync(session, input, context.RequestAborted);

        await AnswerAsync(context, refusal is null ? new { step = "create", options } : null, refusal);
    }

    private static async Task EnrolAsync(HttpContext context)
    {
        if (await BrowserCallAsync(context) is not { } session)
        {
            return;
        }

        if (await ReadAsync<RegistrationInput>(context) is not { } input)
        {
            return;
        }

        var (credentialId, refusal) = await context.RequestServices.GetRequiredService<ApprovalService>()
            .EnrolAsync(session, input, context.RequestAborted);

        await AnswerAsync(context, refusal is null ? new { status = "added", credential_id = credentialId } : null, refusal);
    }

    // ---- Shared ------------------------------------------------------------------------------------

    /// <summary>
    /// The checks every browser <c>POST</c> shares: the broker's own origin, then a signed-in approver.
    /// <see langword="null"/> once a refusal was written.
    /// </summary>
    private static async Task<ApproverSession?> BrowserCallAsync(HttpContext context)
    {
        context.Response.Headers.CacheControl = "no-store";
        var settings = context.RequestServices.GetRequiredService<ApprovalService>().Settings;

        if (!string.Equals(context.Request.Headers.Origin.ToString(), settings.Origin, StringComparison.Ordinal))
        {
            await GitHubTokenEndpoint.RefuseAsync(context, ApprovalService.Refusal(
                "cross_origin_request", "This call must come from the broker's own pages."));
            return null;
        }

        if (context.RequestServices.GetRequiredService<ApproverSignIn>().Session(context) is not { } session)
        {
            await GitHubTokenEndpoint.RefuseAsync(context, new BrokerRefusal(
                StatusCodes.Status401Unauthorized, "not_signed_in", "Sign in on the broker's page first; the sign-in may have expired."));
            return null;
        }

        return session;
    }

    /// <summary>Read a JSON body of a known shape, or write <c>webauthn_malformed</c> and answer <see langword="null"/>.</summary>
    private static async Task<T?> ReadAsync<T>(HttpContext context)
        where T : class
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[8 * 1024];
        int read;

        while ((read = await context.Request.Body.ReadAsync(chunk, context.RequestAborted)) > 0)
        {
            if (buffer.Length + read > MaxBodyBytes)
            {
                await GitHubTokenEndpoint.RefuseAsync(context, new BrokerRefusal(
                    StatusCodes.Status413PayloadTooLarge, "request_too_large", $"The request body is over {MaxBodyBytes} bytes."));
                return null;
            }

            buffer.Write(chunk, 0, read);
        }

        try
        {
            if (buffer.Length > 0 && JsonSerializer.Deserialize<T>(buffer.ToArray(), Wire) is { } value)
            {
                return value;
            }
        }
        catch (JsonException)
        {
            // Below: the same refusal as an empty body. A body of any other shape, a "yes" included,
            // is not an answer this broker reads (S-81).
        }

        await GitHubTokenEndpoint.RefuseAsync(context, new BrokerRefusal(
            StatusCodes.Status400BadRequest, "webauthn_malformed", WebAuthnFailures.Describe(WebAuthnFailure.Malformed)));
        return null;
    }

    private static async Task AnswerAsync(HttpContext context, object? value, BrokerRefusal? refusal)
    {
        context.Response.Headers.CacheControl = "no-store";

        if (refusal is not null)
        {
            await GitHubTokenEndpoint.RefuseAsync(context, refusal);
            return;
        }

        context.Response.StatusCode = StatusCodes.Status200OK;
        context.Response.ContentType = "application/json";
        await JsonSerializer.SerializeAsync(context.Response.Body, value, value!.GetType(), Wire, context.RequestAborted);
    }

    private static Task ProblemPageAsync(HttpContext context, BrokerRefusal refusal, ApproverSession? session = null)
    {
        var text = Localizer(context);

        var body = "<p>" + ApprovalText.Html(text, ApprovalText.Refused) + "</p><p>" + WebUtility.HtmlEncode(refusal.Description)
            + " (<code>" + WebUtility.HtmlEncode(refusal.Code) + "</code>)</p>"
            + (session is null ? string.Empty : "<p><small>" + ApprovalText.Html(text, ApprovalText.SignedInAs, Code(session.Subject)) + "</small></p>");

        return PageAsync(context, refusal.Status, ApprovalText.Html(text, ApprovalText.ProblemTitle), body, dataAttributes: null);
    }

    /// <summary>
    /// One page: a strict content security policy with a nonce for its one script and its one style,
    /// never cached, never framed.
    /// </summary>
    private static async Task PageAsync(HttpContext context, int status, string titleHtml, string bodyHtml, string? dataAttributes)
    {
        var nonce = WebAuthnEncoding.Encode(RandomNumberGenerator.GetBytes(16));
        var headers = context.Response.Headers;

        context.Response.StatusCode = status;
        context.Response.ContentType = "text/html; charset=utf-8";
        headers.CacheControl = "no-store";
        headers.ContentSecurityPolicy =
            $"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; "
            + "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
        headers.XContentTypeOptions = "nosniff";
        headers["Referrer-Policy"] = "no-referrer";

        var language = WebUtility.HtmlEncode(CultureInfo.CurrentUICulture.TwoLetterISOLanguageName is { Length: 2 } two ? two : "en");

        var html = new StringBuilder()
            .Append("<!doctype html><html lang=\"").Append(language).Append("\"><head><meta charset=\"utf-8\">")
            .Append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
            .Append("<title>").Append(titleHtml).Append("</title>")
            .Append("<style nonce=\"").Append(nonce).Append("\">").Append(Style).Append("</style></head><body>")
            .Append("<main").Append(dataAttributes is null ? string.Empty : " " + dataAttributes).Append('>')
            .Append("<h1>").Append(titleHtml).Append("</h1>").Append(bodyHtml).Append("</main>");

        if (dataAttributes is not null)
        {
            html.Append("<script nonce=\"").Append(nonce).Append("\">").Append(Script).Append("</script>");
        }

        html.Append("</body></html>");

        await context.Response.WriteAsync(html.ToString(), context.RequestAborted);
    }

    /// <summary>The sentences the script shows, as attributes, so the script itself holds no text (the text seam).</summary>
    private static string Data(IStringLocalizer? text, string flow, string doneKey) =>
        $"data-flow=\"{flow}\" data-done=\"{ApprovalText.Html(text, doneKey)}\" "
        + $"data-refused=\"{ApprovalText.Html(text, ApprovalText.Refused)}\" "
        + $"data-unavailable=\"{ApprovalText.Html(text, ApprovalText.PasskeyUnavailable)}\"";

    private static IStringLocalizer? Localizer(HttpContext context) =>
        context.RequestServices.GetService<IStringLocalizer<ApprovalTextResources>>();

    private static string Code(string value) => "<code>" + WebUtility.HtmlEncode(value) + "</code>";

    private static string Utc(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);

    /// <summary>An approval id: 16 bytes, base64url, 22 characters.</summary>
    internal static bool IsId(string id) => id.Length == 22 && IsBase64Url(id);

    private static bool IsBase64Url(string value) => value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    private sealed record EnrolmentStart(string? Invitation);

    private const string Style =
        "body{font-family:system-ui,sans-serif;max-width:40rem;margin:2rem auto;padding:0 1rem;line-height:1.5}"
        + "code{background:#f2f2f2;padding:0 .2rem}button{font-size:1rem;padding:.5rem 1rem}";

    /// <summary>
    /// The pages' one script: asks the broker for options, hands them to the browser's WebAuthn API,
    /// and posts the answer back. Code, not text: every sentence it shows comes from the page's data
    /// attributes or the broker's refusal.
    /// </summary>
    private const string Script = """
        (() => {
          const main = document.querySelector('main');
          const out = document.getElementById('status');
          const dec = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));
          const enc = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
          const post = async (url, body) => {
            const r = await fetch(url, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
            let j = {};
            try { j = await r.json(); } catch (e) { }
            return { ok: r.ok, j };
          };
          const refuse = j => { out.textContent = main.dataset.refused + ' ' + (j.error_description || '') + ' (' + (j.error || 'error') + ')'; };
          const get = async o => {
            const c = await navigator.credentials.get({ publicKey: { challenge: dec(o.challenge), rpId: o.rp_id, userVerification: 'required', timeout: o.timeout_ms,
              allowCredentials: o.allow_credentials.map(id => ({ type: 'public-key', id: dec(id) })) } });
            return { credential_id: enc(c.rawId), client_data_json: enc(c.response.clientDataJSON), authenticator_data: enc(c.response.authenticatorData), signature: enc(c.response.signature) };
          };
          const create = async o => {
            const c = await navigator.credentials.create({ publicKey: { challenge: dec(o.challenge), rp: { id: o.rp_id, name: o.rp_id },
              user: { id: dec(o.user_id), name: o.user_name, displayName: o.user_name },
              pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
              authenticatorSelection: { userVerification: 'required', residentKey: 'preferred' }, attestation: 'none', timeout: o.timeout_ms,
              excludeCredentials: o.exclude_credentials.map(id => ({ type: 'public-key', id: dec(id) })) } });
            return { client_data_json: enc(c.response.clientDataJSON), attestation_object: enc(c.response.attestationObject) };
          };
          const approve = async () => {
            let r = await post(main.dataset.path + '/options');
            if (!r.ok) return refuse(r.j);
            r = await post(main.dataset.path, await get(r.j));
            if (!r.ok) return refuse(r.j);
            out.textContent = main.dataset.done;
          };
          const enrol = async () => {
            let r = await post('/passkeys/add/options', main.dataset.invitation ? { invitation: main.dataset.invitation } : {});
            if (!r.ok) return refuse(r.j);
            if (r.j.step === 'assert') {
              r = await post('/passkeys/add/assert', await get(r.j.options));
              if (!r.ok) return refuse(r.j);
            }
            r = await post('/passkeys/add', await create(r.j.options));
            if (!r.ok) return refuse(r.j);
            out.textContent = main.dataset.done;
          };
          document.getElementById('go').addEventListener('click', async ev => {
            ev.target.disabled = true;
            try { await (main.dataset.flow === 'approve' ? approve() : enrol()); }
            catch (e) { out.textContent = main.dataset.unavailable; }
            finally { ev.target.disabled = false; }
          });
        })();
        """;
}

/// <summary>The type an <c>IStringLocalizer</c> for the approval pages is registered against.</summary>
/// <remarks>
/// A marker rather than <see cref="ApprovalText"/> itself, which is static and so cannot be a type
/// argument. Register <c>IStringLocalizer&lt;ApprovalTextResources&gt;</c> before <c>AddBoltwayBroker</c>;
/// its keys are the constants on <see cref="ApprovalText"/>, and <c>MapBoltwayBroker</c> refuses a
/// translation whose placeholders differ from the English.
/// </remarks>
public sealed class ApprovalTextResources
{
    private ApprovalTextResources()
    {
    }
}
