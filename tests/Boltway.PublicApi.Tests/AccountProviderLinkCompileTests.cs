using Boltway.AuthorizationServer.Interaction;

namespace Boltway.PublicApi.Tests;

/// <summary>
/// A themed renderer reads how many accounts are linked at a provider, from an assembly with no
/// <c>InternalsVisibleTo</c> grant. The build is the test.
/// </summary>
public sealed class AccountProviderLinkCompileTests
{
    [Fact]
    public void A_renderer_can_read_and_set_the_linked_count()
    {
        var two = new AccountProviderLink("google", "Google", "/external/google/link", Linked: true) { LinkedAccounts = 2 };
        var one = new AccountProviderLink("google", "Google", "/external/google/link", Linked: true);
        var none = new AccountProviderLink("google", "Google", "/external/google/link", Linked: false);

        Assert.Equal(2, two.LinkedAccounts);
        Assert.Equal(1, one.LinkedAccounts);
        Assert.Equal(0, none.LinkedAccounts);
    }
}
