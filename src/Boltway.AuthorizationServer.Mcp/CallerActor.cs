using Boltway.AuthorizationServer.Administration;
using Boltway.OAuth.Primitives.Ids;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Boltway.AuthorizationServer.Mcp;

/// <summary>Who is asking, as the administration operations record it.</summary>
internal static class CallerActor
{
    /// <summary>The validated token's subject and client, read the way the HTTP admin API reads them.</summary>
    /// <param name="services">The request's services.</param>
    /// <returns>The actor every audit line on this surface is attributed to.</returns>
    /// <remarks>
    /// Taken from the request's principal, which the resource server's bearer middleware set from the
    /// validated access token, so the audit line names the person and the client - never "the MCP server".
    /// </remarks>
    public static Actor From(IServiceProvider services)
    {
        var user = services.GetRequiredService<IHttpContextAccessor>().HttpContext?.User;
        var subject = user?.FindFirst("sub")?.Value;

        return new Actor(ActorKind.Client, string.IsNullOrEmpty(subject) ? null : SubjectId.FromStorage(subject))
        {
            Client = user?.FindFirst("client_id")?.Value,
        };
    }
}
