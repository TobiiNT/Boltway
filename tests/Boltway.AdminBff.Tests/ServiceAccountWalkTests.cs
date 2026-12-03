using System.Net;
using System.Text.Json;
using Boltway.AdminBff;
using Xunit;

namespace Boltway.AdminBff.Tests;

/// <summary>
/// The service accounts page reads <c>GET /admin/service-accounts</c> (E-52) a page at a time and
/// says when the list it shows may be short.
/// </summary>
/// <remarks>
/// Driven with a fake page source rather than a server, because what is under test is the walk: which
/// cursor it sends next, when it stops, and that it never presents a partial list as a whole one.
/// </remarks>
public sealed class ServiceAccountWalkTests
{
    private static AdminResult Page(string json) =>
        new(HttpStatusCode.OK, JsonDocument.Parse(json).RootElement.Clone());

    private static readonly AdminResult Forbidden =
        new(HttpStatusCode.Forbidden, default, "insufficient_scope", "users:read");

    private static string Entry(string handle) =>
        $$"""{"handle":"{{handle}}","subject":"01S","role":["operator"],"client_id":"svc-{{handle}}","scopes":["users:read"],"enabled":true}""";

    [Fact]
    public async Task It_follows_the_cursor_to_the_end_and_shapes_each_entry_for_the_page()
    {
        var asked = new List<string?>();

        var result = await ServiceAccountWalk.CollectAsync(
            (after, _) =>
            {
                asked.Add(after);
                return Task.FromResult(after is null
                    ? Page($$"""{"service_accounts":[{{Entry("one")}}],"accounts_scanned":100,"next_after":"cursor-1"}""")
                    : Page($$"""{"service_accounts":[{{Entry("two")}}],"accounts_scanned":3,"next_after":null}"""));
            },
            CancellationToken.None);

        Assert.Equal([null, "cursor-1"], asked);
        Assert.Null(result.Refusal);
        Assert.False(result.Incomplete);

        var entries = result.Entries.EnumerateArray().ToList();
        Assert.Equal(["one", "two"], entries.Select(e => e.GetProperty("handle").GetString()));

        // The shape the renderer has always read: the owner's roles beside the service account.
        Assert.Equal("operator", entries[0].GetProperty("role")[0].GetString());
        Assert.Equal("svc-one", entries[0].GetProperty("service_account").GetProperty("client_id").GetString());
        Assert.True(entries[0].GetProperty("service_account").GetProperty("enabled").GetBoolean());
    }

    [Fact]
    public async Task A_refused_first_page_is_the_refusal_of_the_whole_page()
    {
        var result = await ServiceAccountWalk.CollectAsync((_, _) => Task.FromResult(Forbidden), CancellationToken.None);

        Assert.Same(Forbidden, result.Refusal);
    }

    [Fact]
    public async Task A_later_page_failing_leaves_a_list_marked_incomplete()
    {
        var result = await ServiceAccountWalk.CollectAsync(
            (after, _) => Task.FromResult(after is null
                ? Page($$"""{"service_accounts":[{{Entry("one")}}],"accounts_scanned":100,"next_after":"cursor-1"}""")
                : Forbidden),
            CancellationToken.None);

        Assert.Null(result.Refusal);
        Assert.True(result.Incomplete);
        Assert.Single(result.Entries.EnumerateArray());
    }

    [Fact]
    public async Task It_stops_at_the_page_cap_and_says_the_list_may_be_incomplete()
    {
        var calls = 0;

        var result = await ServiceAccountWalk.CollectAsync(
            (_, _) =>
            {
                calls++;
                return Task.FromResult(Page($$"""{"service_accounts":[],"accounts_scanned":100,"next_after":"more-{{calls}}"}"""));
            },
            CancellationToken.None);

        Assert.Equal(ServiceAccountWalk.PageCap, calls);
        Assert.True(result.Incomplete);
    }
}
