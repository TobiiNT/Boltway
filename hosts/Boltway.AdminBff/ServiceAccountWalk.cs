using System.Text.Json;

namespace Boltway.AdminBff;

/// <summary>What the service accounts page found, and whether it can say it found all of them.</summary>
/// <param name="Entries">
/// A JSON array of <c>{handle, role, service_account}</c>, the shape the renderer reads.
/// </param>
/// <param name="Incomplete">The walk stopped before the end, at the cap or on a failed page.</param>
/// <param name="Refusal">The first page was refused, so there is no list to show at all.</param>
public sealed record ServiceAccountWalkResult(JsonElement Entries, bool Incomplete, AdminResult? Refusal);

/// <summary>
/// Reads <c>GET /admin/service-accounts</c> (E-52) a page at a time, for the service accounts page.
/// </summary>
/// <remarks>
/// <para>
/// <b>One request per page of accounts.</b> This page used to walk <c>/admin/users</c> and ask for each
/// account's service account in turn, one request per account. The authorization server now does that
/// walk itself and answers with what it found among the accounts it read, so a view of this page costs
/// at most <see cref="PageCap"/> requests whatever the directory holds.
/// </para>
/// <para>
/// <b>It never presents a partial list as a whole one.</b> Stopping at the cap, or on a page after the
/// first that fails, marks the result incomplete, and the page says so before it draws the table. A
/// first page that fails is a refusal of the whole page instead, so the operator is told which rule
/// refused rather than shown an empty table that reads as "there are none".
/// </para>
/// <para>
/// A separate type, rather than a loop inside the endpoint, so the walk can be tested without standing
/// up an authorization server and an OIDC sign-in around it.
/// </para>
/// </remarks>
public static class ServiceAccountWalk
{
    /// <summary>How many pages one view of the page reads before it stops and says so.</summary>
    /// <remarks>Four pages of a hundred accounts, the same reach the per-account walk had at most.</remarks>
    public const int PageCap = 4;

    /// <summary>Walk the pages.</summary>
    /// <param name="page">Reads one page, given the previous page's <c>next_after</c> or null for the first.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>What was found.</returns>
    public static async Task<ServiceAccountWalkResult> CollectAsync(
        Func<string?, CancellationToken, Task<AdminResult>> page,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(page);

        var entries = new List<object>();
        var incomplete = false;
        string? after = null;

        for (var read = 0; ; read++)
        {
            if (read == PageCap)
            {
                incomplete = true;
                break;
            }

            var result = await page(after, cancellationToken).ConfigureAwait(false);

            if (!result.Ok)
            {
                if (read == 0)
                {
                    return new ServiceAccountWalkResult(default, false, result);
                }

                incomplete = true;
                break;
            }

            if (result.Body.ValueKind is JsonValueKind.Object
                && result.Body.TryGetProperty("service_accounts", out var found)
                && found.ValueKind is JsonValueKind.Array)
            {
                foreach (var entry in found.EnumerateArray())
                {
                    entries.Add(new
                    {
                        handle = AdminMarkup.Text(entry, "handle"),
                        role = AdminMarkup.Texts(entry, "role"),
                        service_account = new
                        {
                            client_id = AdminMarkup.Text(entry, "client_id"),
                            scopes = AdminMarkup.Texts(entry, "scopes"),
                            enabled = entry.TryGetProperty("enabled", out var enabled)
                                && enabled.ValueKind is JsonValueKind.True,
                        },
                    });
                }
            }

            after = result.Body.ValueKind is JsonValueKind.Object
                && result.Body.TryGetProperty("next_after", out var next)
                && next.ValueKind is JsonValueKind.String
                    ? next.GetString()
                    : null;

            if (after is not { Length: > 0 })
            {
                break;
            }
        }

        return new ServiceAccountWalkResult(JsonSerializer.SerializeToElement(entries), incomplete, null);
    }
}
