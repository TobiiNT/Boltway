using System.Collections.Frozen;
using Boltway.AuthorizationServer.Administration;
using Boltway.Mcp;

namespace Boltway.AuthorizationServer.Mcp;

/// <summary>
/// Which scope opens which administration tool. The one table both the listing and the call read.
/// </summary>
/// <remarks>
/// <para>
/// <b>The same scopes as the HTTP admin API, on purpose.</b> A deployment already decides who holds
/// <c>users:read</c> - on Boltway's own host that is <c>AdminRoleScopePolicy</c>, which withholds the
/// administrative scopes from every account whose role it was not told about - and this surface
/// inherits that decision rather than introducing a second vocabulary somebody would have to keep in
/// step with the first.
/// </para>
/// <para>
/// <b>A tool absent from this table is refused to everyone.</b> Failing closed is the only safe
/// default for a surface over the account directory: a tool added to <see cref="AdministrationTools"/> or <see cref="AdministrationWriteTools"/>
/// and forgotten here is invisible and uncallable, which a test notices, rather than open to any
/// caller with a token, which nothing would.
/// </para>
/// </remarks>
public static class AdministrationToolScopes
{
    /// <summary>Tool name to the scopes any one of which opens it, narrowest first.</summary>
    /// <remarks>
    /// Narrowest first because the first is what a refusal names: a caller told to re-authorize for
    /// <c>roles:read</c> gets the vocabulary and not the directory, which is the least it needed.
    /// </remarks>
    public static IReadOnlyDictionary<string, IReadOnlyList<string>> ByTool { get; } =
        new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal)
        {
            [AdministrationTools.UserList] = [AdminScopes.Read],
            [AdministrationTools.UserGet] = [AdminScopes.Read],
            [AdministrationTools.RoleList] = [AdminScopes.RolesRead, AdminScopes.Read],
            [AdministrationTools.ServiceAccountGet] = [AdminScopes.Read],
            [AdministrationTools.ServiceAccountList] = [AdminScopes.Read],
            [AdministrationTools.AuditRead] = [AdminScopes.Read],
            [AdministrationWriteTools.RolesChange] = [AdminScopes.Write],
            [AdministrationWriteTools.Disable] = [AdminScopes.Write],
            [AdministrationWriteTools.Enable] = [AdminScopes.Write],
            [AdministrationWriteTools.DisplayNameSet] = [AdminScopes.Write],
            [AdministrationWriteTools.SessionsRevoke] = [AdminScopes.Write],
            [AdministrationWriteTools.ServiceAccountDisable] = [AdminScopes.Write],
            [AdministrationProposalTools.RoleGrant] = [AdminScopes.Write],
            [AdministrationProposalTools.RoleRevoke] = [AdminScopes.Write],
            [AdministrationProposalTools.RolePermissions] = [AdminScopes.RolesWrite, AdminScopes.Write],
            [AdministrationProposalTools.ServiceAccountIssue] = [AdminScopes.Write],
            [AdministrationProposalTools.AccountCreate] = [AdminScopes.Write],
            [AdministrationProposalTools.AccountKind] = [AdminScopes.Write],
            [AdministrationProposalTools.PasswordReset] = [AdminScopes.Write],
            [AdministrationProposalTools.Anonymise] = [AdminScopes.Write],
            [AdministrationProposalTools.List] = [AdminScopes.Read],
            [AdministrationProposalTools.Get] = [AdminScopes.Read],
        }.ToFrozenDictionary(StringComparer.Ordinal);

    /// <summary>Does <paramref name="caller"/> hold a scope that opens <paramref name="tool"/>?</summary>
    /// <param name="caller">The authenticated caller.</param>
    /// <param name="tool">The tool's protocol name.</param>
    /// <returns>True only when a readable scope claim carried one of the tool's scopes.</returns>
    /// <remarks>
    /// <see cref="CallerPrincipal.Grants"/> answers null when the token carried no scope claim at all,
    /// and this reads null as no. Every token this server mints for an administrative resource carries
    /// one, so an absent claim is a token from somewhere else, and the directory is the wrong place to
    /// give it the benefit of the doubt.
    /// </remarks>
    public static bool Allows(CallerPrincipal caller, string tool)
    {
        ArgumentNullException.ThrowIfNull(caller);

        return ByTool.TryGetValue(tool, out var anyOf) && anyOf.Any(scope => caller.Grants(scope) == true);
    }

    /// <summary>The refusal for a caller <see cref="Allows"/> said no to.</summary>
    /// <param name="tool">The tool's protocol name.</param>
    /// <returns>The exception to put on the wire.</returns>
    public static ConnectorToolException Refusal(string tool) =>
        ByTool.TryGetValue(tool, out var anyOf)
            ? new InsufficientScopeException(anyOf[0])
            : new ConnectorToolException($"Tool `{tool}` is not an administration tool.", "forbidden");

    /// <summary>Refuse unless <paramref name="caller"/> may use <paramref name="tool"/>.</summary>
    /// <param name="caller">The authenticated caller.</param>
    /// <param name="tool">The tool's protocol name.</param>
    /// <remarks>
    /// The tools call this themselves as well as being behind the policy. The policy is what hides and
    /// refuses on the wire; this is what keeps a tool safe if it is ever registered on an MCP server
    /// that forgot <c>WithBoltwayToolPolicy</c>, which would otherwise be a directory open to any token.
    /// </remarks>
    public static void Demand(CallerPrincipal caller, string tool)
    {
        if (!Allows(caller, tool))
        {
            throw Refusal(tool);
        }
    }
}

/// <summary>The tool policy for the administration surface: <see cref="AdministrationToolScopes"/>, applied.</summary>
public sealed class AdministrationToolPolicy : IConnectorToolPolicy
{
    /// <inheritdoc />
    public bool Allows(CallerPrincipal caller, string tool) => AdministrationToolScopes.Allows(caller, tool);

    /// <inheritdoc />
    public ConnectorToolException Refusal(CallerPrincipal caller, string tool) => AdministrationToolScopes.Refusal(tool);
}
