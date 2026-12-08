using Boltway.AuthorizationServer.Abstractions.Users;
using Boltway.AuthorizationServer.Administration;
using Boltway.AuthorizationServer.Configuration;
using Boltway.AuthorizationServer.Endpoints;
using Boltway.AuthorizationServer.Interaction;
using Boltway.OAuth.Primitives.Ids;

namespace Boltway.PublicApi.Tests;

/// <summary>
/// An account's display name, as a deployment reaches it from an assembly with no
/// <c>InternalsVisibleTo</c> grant.
/// </summary>
/// <remarks>
/// The build is the test: each line below is a member a customer's store, renderer or admin client
/// compiles against, so removing or renaming one fails here and not in somebody's deployment. The
/// positional constructors are used as they were before the name existed, which is what shows that
/// adding it broke nobody.
/// </remarks>
public sealed class DisplayNameCompileTests
{
    [Fact]
    public void An_account_carries_an_optional_display_name_and_the_old_constructor_still_links()
    {
        var unnamed = new UserAccount(SubjectId.FromStorage("s-1"), "ada", "ada@example.com", true, null);
        var named = unnamed with { DisplayName = "Ada Lovelace" };

        Assert.Null(unnamed.DisplayName);
        Assert.Equal("Ada Lovelace", named.DisplayName);
    }

    [Fact]
    public void The_rule_every_surface_applies_is_public_so_a_customer_surface_can_apply_it_too()
    {
        Assert.Equal(128, UserAdministration.MaxDisplayNameLength);

        Assert.True(UserAdministration.TryNormalizeDisplayName("  Ada Lovelace ", out var name));
        Assert.Equal("Ada Lovelace", name);

        Assert.True(UserAdministration.TryNormalizeDisplayName(string.Empty, out var cleared));
        Assert.Null(cleared);

        Assert.False(UserAdministration.TryNormalizeDisplayName("   ", out _));
    }

    [Fact]
    public void The_admin_wire_types_carry_the_name_beside_the_old_positional_members()
    {
        var patch = new PatchUserRequest(Role: "founder") { DisplayName = "Ada Lovelace" };
        var view = AdminUserView.Of(new UserAccount(SubjectId.FromStorage("s-1"), "ada", null, false, null)
        {
            DisplayName = "Ada Lovelace",
        });

        Assert.Equal("Ada Lovelace", patch.DisplayName);
        Assert.Equal("Ada Lovelace", view.DisplayName);
        Assert.Equal("/me/name", AuthorizationServerPaths.MeName);
    }

    [Fact]
    public void A_themed_renderer_reads_the_name_from_the_page_models_and_the_text_keys_are_public()
    {
        var account = new AccountPageModel("ada", null, false, [], true, null, [], "f", "t", null)
        {
            DisplayName = "Ada Lovelace",
            SetDisplayNameUrl = AuthorizationServerPaths.MeName,
            DisplayNameMaxLength = UserAdministration.MaxDisplayNameLength,
            DisplayNameRefused = true,
            AttemptedDisplayName = "x",
        };

        Assert.Equal("Ada Lovelace", account.DisplayName);

        string[] keys =
        [
            InteractionText.AccountName, InteractionText.AccountNameNone, InteractionText.AccountNameSave,
            InteractionText.AccountNameHint, InteractionText.AccountNameRefused, InteractionText.ConsentSignedInAs,
        ];

        Assert.Equal(keys.Length, keys.Distinct().Count());
    }
}
