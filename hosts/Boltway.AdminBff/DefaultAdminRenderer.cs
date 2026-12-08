using System.Globalization;
using System.Text;
using System.Text.Json;

using static Boltway.AdminBff.AdminMarkup;

namespace Boltway.AdminBff;

/// <summary>
/// The shipped admin pages.
/// </summary>
/// <remarks>
/// <para>
/// <b>Everything interpolated is encoded, without exception.</b> These pages render handles, email
/// addresses, roles and audit details that an operator typed and that this app has never validated -
/// it is a client, not the directory - so "it came from our own API" is not a reason to trust a
/// string. <see cref="AdminMarkup.Encode"/> is the only way a value reaches the output.
/// </para>
/// <para>
/// <b>Every sentence comes from <see cref="AdminText"/>, and none is a literal here.</b> That said
/// "English only" for a while and gave a reason that was true when it was written - an internal
/// tool's second localization mechanism is a cost with no reader. The reader appeared: a deployment
/// whose other pages are all in Vietnamese has operators who read these in Vietnamese too.
/// </para>
/// </remarks>
public sealed class DefaultAdminRenderer : IAdminRenderer
{
    private readonly IAdminLayout _layout;
    private readonly AdminText _text;
    private readonly IReadOnlyCollection<string>? _adminRoles;
    private readonly IReadOnlyCollection<string>? _permissions;

    /// <summary>
    /// The one script this app serves, and the only page element that needs any.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A file in <c>wwwroot</c>, so <c>default-src 'self'</c> covers it and the policy the shell
    /// sends is unchanged - no <c>script-src</c>, no nonce, nothing inline. It is emitted beside the
    /// copy buttons rather than in the shell, so the pages with nothing to copy are still the
    /// zero-JavaScript pages §7.1 counted as the BFF's advantage.
    /// </para>
    /// <para>
    /// Public for the same reason <see cref="DefaultAdminLayout.ShippedStylesheet"/> is: a
    /// deployment serving this app behind a path prefix, or a replacement renderer wanting the same
    /// behaviour, should not have to re-derive the path from a string in a method body.
    /// </para>
    /// </remarks>
    public const string ClipboardScript = "/js/copy.js";

    /// <summary>
    /// The shipped pages in the shipped shell, as one shared instance.
    /// </summary>
    /// <remarks>
    /// What <see cref="IAdminRenderer"/>'s default members fall back to. It exists because a default
    /// interface member has no dependency injection: it cannot reach the layout, the words or the
    /// roles a deployment configured, so the only thing it can honestly render is this app's own
    /// page in this app's own shell. Stateless and immutable, hence shared.
    /// </remarks>
    public static DefaultAdminRenderer Shipped { get; } = new();

    /// <summary>The shipped pages, in the shipped shell and the built-in English.</summary>
    public DefaultAdminRenderer()
        : this(new DefaultAdminLayout(), AdminText.Default, adminRoles: null)
    {
    }

    /// <summary>The shipped pages, in a deployment's shell, words and roles.</summary>
    /// <param name="layout">Where the markup goes.</param>
    /// <param name="text">The deployment's words. <see cref="AdminText.Default"/> for English.</param>
    /// <param name="adminRoles">
    /// The roles this deployment grants <c>users:read</c> and <c>users:write</c> to, from
    /// <c>ADMIN_ROLES</c>. <see langword="null"/> or empty when the app was not told, and then the
    /// pages say nothing about administration rather than naming a set they were never given.
    /// </param>
    /// <param name="permissions">
    /// The permission vocabulary this deployment's resource server understands, from
    /// <c>ADMIN_PERMISSIONS</c>. <see langword="null"/> or empty when the app was not told, and the
    /// roles page keeps its free-text box. This is the deployment's own list, not the server's
    /// rule - the server stores any permission string - which is why the picker it feeds keeps an
    /// extras box beside it rather than becoming a closed list.
    /// </param>
    public DefaultAdminRenderer(
        IAdminLayout layout, AdminText text, IReadOnlyCollection<string>? adminRoles,
        IReadOnlyCollection<string>? permissions = null)
    {
        ArgumentNullException.ThrowIfNull(layout);
        ArgumentNullException.ThrowIfNull(text);

        _layout = layout;
        _text = text;
        _adminRoles = adminRoles is { Count: > 0 } ? adminRoles : null;
        _permissions = permissions is { Count: > 0 } ? permissions : null;
    }

    /// <summary>
    /// An audit timestamp, as something a person reads.
    /// </summary>
    /// <param name="value">The API's <c>at</c>, an RFC 3339 instant.</param>
    /// <remarks>
    /// <para>
    /// The API sends <c>2026-08-13T08:00:31.0367474+00:00</c> and the page printed it. Seven
    /// fractional digits and a <c>T</c> is a wire format, and it was the widest column on the page -
    /// the audit table's whole left edge given over to precision no operator uses. It is public
    /// because it is the third thing a stylesheet could not supply, and a replacement renderer
    /// wanting the same answer should not have to re-derive it.
    /// </para>
    /// <para>
    /// <b>Still UTC, and it says so.</b> Converting to the reader's zone means knowing it, and this
    /// app is not told - a deployment's operators are not necessarily where its server is. Printing
    /// a local-looking time that is actually UTC is how somebody reads an incident an hour wrong, so
    /// the suffix stays until there is a real timezone to use.
    /// </para>
    /// <para>
    /// Anything that does not parse is passed through untouched. A timestamp this app cannot read is
    /// still evidence, and swallowing it would be the audit log losing a row to a formatting rule.
    /// </para>
    /// </remarks>
    public static string Moment(string value) =>
        DateTimeOffset.TryParse(
            value, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var at)
            ? at.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture)
            : value;

    /// <inheritdoc />
    public string RenderAccounts(AccountsViewModel model)
    {
        ArgumentNullException.ThrowIfNull(model);

        var body = new StringBuilder(Notice(model.Notice, model.NoticeValue));

        // The heading and the one thing this page lets an operator start, on one line. The link was
        // a paragraph of its own under the heading and read as a sentence about the table; it is
        // the page's primary action, and `action` is what lets a sheet draw it as one.
        //
        // The table sits in a box of its own because a table cannot scroll sideways and a box can:
        // on a phone the fourth column was off the edge of the page with no way to reach it.
        body.Append("<div class=\"page-head\"><h1>").Append(_text[AdminText.NavAccounts]).Append("</h1>")
            .Append("<a class=\"action\" href=\"/users/new\">")
            .Append(_text[AdminText.CreateAccount]).Append("</a></div>")
            .Append("<div class=\"table-wrap\"><table><thead><tr><th>")
            .Append(_text[AdminText.ColumnHandle])
            // Beside the handle and not instead of it: the handle is what signs in and what the
            // link goes to, and the name is what a person is called. Empty for an account nobody
            // named, which is most of them until somebody does.
            .Append("</th><th>").Append(_text[AdminText.ColumnName])
            .Append("</th><th>").Append(_text[AdminText.ColumnEmail])
            .Append("</th><th>").Append(_text[AdminText.ColumnRole])
            .Append("</th><th>").Append(_text[AdminText.ColumnState])
            .Append("</th></tr></thead><tbody>");

        var users = model.Page.ValueKind is JsonValueKind.Array ? model.Page
            : model.Page.ValueKind is not JsonValueKind.Object ? default
            : model.Page.TryGetProperty("item1", out var a) ? a
            : model.Page.TryGetProperty("users", out var b) ? b
            : default;

        var listed = 0;

        if (users.ValueKind is JsonValueKind.Array)
        {
            foreach (var user in users.EnumerateArray())
            {
                var handle = Text(user, "handle");

                listed++;

                body.Append("<tr><td><a href=\"/users/").Append(Encode(Uri.EscapeDataString(handle))).Append("\">")
                    .Append(Encode(handle)).Append("</a></td><td>")
                    .Append(Encode(Text(user, "display_name")))
                    .Append("</td><td>")
                    .Append(Encode(Text(user, "email")))
                    .Append(Flag(user, "email_verified") ? " <span class=\"verified\">✓</span>" : string.Empty)
                    .Append("</td><td>").Append(Chips(Texts(user, "role")))
                    // Marked in the list as well as on the detail page, because "who can administer
                    // this directory" is a question asked of the whole table, and answering it
                    // one account at a time means opening every row.
                    .Append(_adminRoles is not null
                        // Any of them, not the whole string. An account holding two roles has a
                        // space-separated value, which matched no configured role at all.
                        && Texts(user, "role").Any(r => _adminRoles.Contains(r, StringComparer.Ordinal))
                            ? " <span class=\"admin-badge\">" + _text[AdminText.AdminBadge] + "</span>"
                            : string.Empty)
                    .Append("</td><td>")
                    .Append(State(Text(user, "disabled_at") is { Length: > 0 }))
                    .Append("</td></tr>");
            }
        }

        body.Append("</tbody></table></div>");

        // Said, rather than left as a header row over nothing: a table with no rows is what a failed
        // read looks like too. Only when the API answered with a list - anything else is a shape
        // this app did not understand, and "there are none" would be a claim about it.
        if (listed == 0 && users.ValueKind is JsonValueKind.Array)
        {
            body.Append("<p class=\"empty\">").Append(_text[AdminText.AccountsNone]).Append("</p>");
        }

        // The cursor, not a page number. E-25 is keyset-paged because subjects are ULIDs, and an
        // offset would make the last page read every page before it.
        if (AdminMarkup.NextCursor(model.Page) is { } next)
        {
            body.Append("<p class=\"pager\"><a href=\"/?after=")
                .Append(Encode(Uri.EscapeDataString(next)))
                .Append("\">").Append(_text[AdminText.NextPage]).Append("</a></p>");
        }

        body.Append(RoleDatalist());

        return Wrap(
            AdminPageKind.Accounts, _text.Plain(AdminText.NavAccounts), body.ToString(),
            model.OperatorName, model.Antiforgery);
    }

    /// <inheritdoc />
    public string RenderAccount(AccountViewModel model)
    {
        ArgumentNullException.ThrowIfNull(model);

        var user = model.Account;
        var handle = Text(user, "handle");
        var hidden = Hidden(model.Antiforgery);
        var body = new StringBuilder(Notice(model.Notice, model.NoticeValue));

        var disabled = Text(user, "disabled_at") is { Length: > 0 };

        // The way back first, then whose page this is and the two facts about them an operator
        // checks before changing anything: whether they can sign in, and whether they administer
        // this directory. Both were on the accounts list and nowhere on the page the list links to,
        // so an operator arriving from a search or an audit row had to read the form's checkbox to
        // learn the account was disabled.
        body.Append(Back("/", AdminText.BackToAccounts))
            .Append("<div class=\"page-head\"><h1>").Append(Encode(handle)).Append("</h1>")
            .Append(State(disabled))
            .Append(_adminRoles is not null
                && Texts(user, "role").Any(r => _adminRoles.Contains(r, StringComparer.Ordinal))
                    ? "<span class=\"admin-badge\">" + _text[AdminText.AdminBadge] + "</span>"
                    : string.Empty)
            .Append("</div>")
            .Append("<dl class=\"facts\">")
            .Append("<dt>").Append(_text[AdminText.FieldSubject]).Append("</dt><dd><code>")
            .Append(Encode(Text(user, "subject"))).Append("</code></dd>")
            .Append("<dt>").Append(_text[AdminText.FieldRealm]).Append("</dt><dd>")
            .Append(Encode(Text(user, "realm"))).Append("</dd>")
            .Append("<dt>").Append(_text[AdminText.FieldPassword]).Append("</dt><dd>")
            .Append(Flag(user, "has_password") ? _text[AdminText.PasswordSet] : _text[AdminText.PasswordNone])
            .Append("</dd></dl>");

        body.Append("<h2>").Append(_text[AdminText.SectionChange]).Append("</h2>")
            .Append("<form method=\"post\" class=\"card\" action=\"/users/")
            .Append(Encode(Uri.EscapeDataString(handle)))
            .Append("/patch\">")
            .Append(hidden)
            .Append(RolesField(Texts(user, "role"), model.Roles))
            .Append(RoleConsequence(TextList(user, "role")))
            .Append("<label for=\"display_name\">").Append(_text[AdminText.ColumnName]).Append("</label>")
            .Append("<input id=\"display_name\" name=\"display_name\" value=\"")
            .Append(Encode(Text(user, "display_name")))
            .Append("\" maxlength=\"128\" autocomplete=\"off\" placeholder=\"")
            .Append(_text[AdminText.PlaceholderDisplayName]).Append("\">")
            .Append("<label for=\"email\">").Append(_text[AdminText.ColumnEmail]).Append("</label>")
            .Append("<input id=\"email\" name=\"email\" value=\"").Append(Encode(Text(user, "email")))
            .Append("\" placeholder=\"").Append(_text[AdminText.PlaceholderClear]).Append("\">")
            // Both labels used to name a state - "Address is proven", "May sign in" - and neither
            // said what turning it off does, which is the only thing an operator is deciding. The
            // caveats under Operations were already written that way; these now match them.
            //
            // The note sits outside the <label>, deliberately. Inside, every word of it would be a
            // click target for the checkbox, so reading the consequence would toggle it.
            .Append("<label><input type=\"checkbox\" name=\"email_verified\" value=\"true\"")
            .Append(Flag(user, "email_verified") ? " checked" : string.Empty)
            .Append("> ").Append(_text[AdminText.EmailVerified]).Append("</label>")
            .Append("<p class=\"field-note\">").Append(_text[AdminText.EmailVerifiedNote]).Append("</p>")
            .Append("<label><input type=\"checkbox\" name=\"enabled\" value=\"true\"")
            .Append(disabled ? string.Empty : " checked")
            .Append("> ").Append(_text[AdminText.SignInAllowed]).Append("</label>")
            .Append("<p class=\"field-note\">").Append(_text[AdminText.SignInAllowedNote]).Append("</p>")
            .Append("<button type=\"submit\" class=\"primary\">")
            .Append(_text[AdminText.Apply]).Append("</button></form>");

        // Each of the three is its own form and its own verb, which is the shape the API has and the
        // reason it has it: none of them is a field somebody could pass to an update by accident.
        body.Append("<h2>").Append(_text[AdminText.SectionOperations]).Append("</h2><div class=\"ops\">")
            .Append(Op(handle, "password", hidden, _text[AdminText.OpPassword], _text[AdminText.OpPasswordCaveat]))
            .Append(Op(handle, "sessions", hidden, _text[AdminText.OpSessions], _text[AdminText.OpSessionsCaveat]))
            .Append(Op(handle, "anonymise", hidden, _text[AdminText.OpAnonymise], _text[AdminText.OpAnonymiseCaveat],
                danger: true, confirm: true))
            .Append("</div>")
            .Append(ServiceAccount(model, handle, hidden))
            .Append(RoleDatalist());

        return Wrap(AdminPageKind.Account, handle, body.ToString(), model.OperatorName, model.Antiforgery);
    }

    /// <summary>The service-account section, and the one place a secret is ever shown.</summary>
    /// <remarks>
    /// <para>
    /// Rendered only when the authorization server answered about one. An older server returns
    /// nothing here and the page is simply the page it was - a section that appeared as an error
    /// would make an upgrade look like a fault.
    /// </para>
    /// <para>
    /// <b>The owner's roles are stated next to the button on purpose.</b> A service account can do
    /// whatever this account can, so creating one on a founder's page is creating a credential with
    /// a founder's reach, and the moment to know that is before pressing rather than after.
    /// </para>
    /// <para>
    /// <b>A live secret takes the whole section over, and everything else waits.</b> It is on screen
    /// for one render and is then gone from every copy anywhere, so the page it is on is the page
    /// for taking it - the enabled checkbox and the two irreversible buttons under it are things
    /// that can be come back to and this cannot. That is also why the two credential fields sit
    /// together in one card: the client id is useless without the secret and the operator is about
    /// to paste both into the same configuration file.
    /// </para>
    /// </remarks>
    private string ServiceAccount(AccountViewModel model, string handle, string hidden)
    {
        if (model.ServiceAccount.ValueKind is not (JsonValueKind.Object or JsonValueKind.Null))
        {
            return string.Empty;
        }

        var none = model.ServiceAccount.ValueKind is JsonValueKind.Null;
        var secret = model.NewSecret is { Length: > 0 } minted ? minted : null;

        // ── the section, and why it is always open ──────────────────────────
        //
        // A disclosure, and it used to arrive closed on every account that already held a service
        // account - the reasoning being that most visits are not about one. That was true of the
        // visits and wrong about the page: the section sat below three others, collapsed to one
        // row, and the only way to learn it could be opened was to already know. The service
        // accounts page now links straight here, and somebody who followed that link to a closed
        // row has been sent to a page that looks like it has nothing on it.
        //
        // Still a <details>, so a reader who wants it out of the way can close it, and so the
        // classes a deployment's sheet hooks are where they were. `id` is the link's target.
        var body = new StringBuilder("<details class=\"service\" id=\"service-account\" open")
            .Append("><summary><span class=\"role-title\">")
            .Append(_text[AdminText.SectionServiceAccount]).Append("</span>");

        // The identifying pair rides on the row, so "does this account have one, and what may it
        // do" is answered without opening anything - the question the whole section is usually
        // visited for. Not when a secret is on screen: the card below is then showing the same id
        // beside the value it goes with, and printing it twice on the one render where it is most
        // closely read would make the reader check whether the two agreed.
        if (!none && secret is null)
        {
            body.Append("<code>").Append(Encode(Text(model.ServiceAccount, "client_id")))
                .Append("</code><span class=\"perms\">");

            foreach (var scope in Texts(model.ServiceAccount, "scopes"))
            {
                body.Append("<code>").Append(Encode(scope)).Append("</code>");
            }

            body.Append("</span>");
        }

        body.Append("</summary><div class=\"service-body\">");

        // First inside it, because it is gone the moment this page is left and everything else here
        // can be read again later.
        if (secret is not null)
        {
            body.Append(SecretCard(model.ServiceAccount, secret));
        }

        var action = "/users/" + Uri.EscapeDataString(handle) + "/service-account";

        if (none)
        {
            return body
                .Append("<p class=\"field-note\">")
                .Append(_text[AdminText.ServiceAccountNone]).Append("</p>")
                .Append("<form method=\"post\" action=\"").Append(Encode(action)).Append("\">")
                .Append(hidden)
                .Append(ScopeField(model.ScopesSupported))
                .Append("<p class=\"field-note\">")
                .Append(_text[AdminText.ServiceAccountCeiling]).Append(' ')
                .Append(Encode(TextList(model.Account, "role"))).Append("</p>")
                .Append("<button type=\"submit\" class=\"primary\">")
                .Append(_text[AdminText.ServiceAccountCreate]).Append("</button></form>")
                .Append("</div></details>")
                .ToString();
        }

        var enabled = Flag(model.ServiceAccount, "enabled");

        return body
            // What it may ask for, first, and changeable in place. The scopes used to be readable
            // here and nowhere editable: the create form asks for them and "issue a new secret"
            // re-sends the ones it found, so the only way to give a service account one more scope
            // was to delete it and make it again, with a new secret to deploy. This form keeps
            // both the client id and the secret, and says so under the boxes.
            .Append("<form method=\"post\" action=\"").Append(Encode(action)).Append("/scopes\">")
            .Append(hidden)
            .Append(ScopeField(model.ScopesSupported, Texts(model.ServiceAccount, "scopes")))
            .Append("<p class=\"field-note\">")
            .Append(_text[AdminText.ServiceAccountScopesKept]).Append("</p>")
            .Append("<button type=\"submit\" class=\"primary\">")
            .Append(_text[AdminText.ServiceAccountScopesApply]).Append("</button></form>")

            .Append("<form method=\"post\" action=\"").Append(Encode(action)).Append("/enabled\">")
            .Append(hidden)
            .Append("<label><input type=\"checkbox\" name=\"enabled\" value=\"true\"")
            .Append(enabled ? " checked" : string.Empty)
            .Append("> ").Append(_text[AdminText.ServiceAccountEnabled]).Append("</label>")

            // Outside the label, like the two above it, so that reading the consequence does not
            // toggle the box.
            .Append("<p class=\"field-note\">")
            .Append(_text[AdminText.ServiceAccountEnabledNote]).Append("</p>")
            .Append("<button type=\"submit\">").Append(_text[AdminText.Apply]).Append("</button></form>")

            // Rotate above delete, and both in the same shape as the account's own operations. They
            // are the two ways a credential ends: one leaves a working service account behind and
            // one does not, so the recoverable one is offered first.
            .Append("<div class=\"ops\">")
            .Append(Op(handle, "service-account/rotate", hidden,
                _text[AdminText.ServiceAccountRotate], _text[AdminText.ServiceAccountRotateCaveat],
                confirm: true))
            .Append(Op(handle, "service-account/delete", hidden,
                _text[AdminText.ServiceAccountDelete], _text[AdminText.ServiceAccountDeleteCaveat],
                danger: true, confirm: true))
            .Append("</div>")
            .Append("</div></details>")
            .ToString();
    }

    /// <summary>
    /// A secret that exists in this response and nowhere else, with the client id beside it.
    /// </summary>
    /// <param name="account">The service account, for the id and scopes - or a JSON null.</param>
    /// <param name="secret">The plaintext, which the server keeps only a digest of.</param>
    /// <remarks>
    /// <para>
    /// <b>The copy buttons are the one script in this app, and they are here rather than in the
    /// shell.</b> The shell is on every page and would then carry a script for a control that
    /// exists on one; putting the <c>&lt;script&gt;</c> beside the buttons keeps the two together,
    /// so a replacement layout cannot leave a dead button behind and every other page stays what
    /// the CSP header says they are. It is a same-origin file, which
    /// <c>default-src 'self'</c> already allows - nothing inline, and no change to the policy.
    /// </para>
    /// <para>
    /// <b>Without it the page still works</b>, which is why the value is in a
    /// <c>&lt;code&gt;</c> the sheet marks as <c>user-select: all</c>: one click selects the whole
    /// credential, which is what somebody with no JavaScript would otherwise be doing by hand
    /// across a string designed to be hard to read.
    /// </para>
    /// <para>
    /// The button carries both labels, because the second one is a sentence and sentences live in
    /// <see cref="AdminText"/>. A script composing "Copied" itself would be the one string on these
    /// pages a deployment could not translate.
    /// </para>
    /// </remarks>
    private string SecretCard(JsonElement account, string secret)
    {
        var body = new StringBuilder("<div class=\"secret-card\">")
            .Append("<p class=\"notice\" role=\"alert\">")
            .Append(_text[AdminText.ServiceAccountSecretOnce]).Append("</p>")
            .Append("<dl class=\"kv\">");

        if (account.ValueKind is JsonValueKind.Object)
        {
            body.Append("<dt>client_id</dt><dd>")
                .Append(Copyable("sa-client-id", Text(account, "client_id"), secret: false))
                .Append("</dd>");
        }

        body.Append("<dt>client_secret</dt><dd>")
            .Append(Copyable("sa-secret", secret, secret: true))
            .Append("</dd></dl>");

        if (account.ValueKind is JsonValueKind.Object)
        {
            body.Append("<p class=\"field-note\">scopes <code>")
                .Append(Encode(TextList(account, "scopes"))).Append("</code></p>");
        }

        // Once per card rather than once per button: the file is one listener over the document, so
        // a second tag would be a second listener on the same clicks.
        return body.Append("<script src=\"").Append(ClipboardScript).Append("\" defer></script>")
            .Append("</div>")
            .ToString();
    }

    /// <summary>One value, selectable in a click and copyable in a press.</summary>
    /// <param name="id">The element id the button points at. Fixed strings, never a handle.</param>
    /// <param name="value">The value itself.</param>
    /// <param name="secret">Whether this is the credential, for the styling that says so.</param>
    private string Copyable(string id, string value, bool secret) =>
        "<code class=\"copyable" + (secret ? " secret" : string.Empty) + "\" id=\"" + Encode(id)
        + "\">" + Encode(value) + "</code>"
        + "<button type=\"button\" class=\"copy\" data-copy=\"" + Encode(id)
        + "\" data-copied=\"" + _text[AdminText.CopyDone] + "\">"
        + _text[AdminText.Copy] + "</button>";

    /// <summary>
    /// How a role's permissions are edited: a box, or the deployment's vocabulary as checkboxes.
    /// </summary>
    /// <param name="id">The role id, for unique control ids - <c>new</c> on the create form.</param>
    /// <param name="held">The permissions the role holds now.</param>
    /// <remarks>
    /// <para>
    /// <b>Unlike the scopes picker, this list is not the server's rule.</b> <c>scopes_supported</c>
    /// is enforced at <c>/authorize</c>, so those checkboxes are a closed field. This list is
    /// <c>ADMIN_PERMISSIONS</c> - the deployment's hand-written copy of its resource server's
    /// vocabulary - and the server stores any string, so the field must not lose what the list
    /// does not name.
    /// </para>
    /// <para>
    /// <b>Hence the union, and it is the part of this method that must not regress:</b> a held
    /// permission outside the vocabulary renders as a checkbox too, ticked. It used to ride in a
    /// free-text box beside the list, which read as two controls for one field; a ticked box is
    /// the same guarantee - saving an unrelated edit cannot silently strip it - with one control.
    /// What was dropped with the box is typing a brand-new permission here, deliberately: the
    /// resource server ignores permission names it does not implement, so a word the vocabulary
    /// has never heard of grants nothing, and the day the resource server learns it is the day
    /// <c>ADMIN_PERMISSIONS</c> does. The CLI and the API still accept anything.
    /// </para>
    /// </remarks>
    private string PermissionsField(string id, IReadOnlyList<string> held)
    {
        if (_permissions is null)
        {
            return "<label for=\"permissions-" + Encode(id) + "\">"
                + _text[AdminText.RolePermissions] + "</label>"
                + "<input id=\"permissions-" + Encode(id) + "\" name=\"permissions\" value=\""
                + Encode(string.Join(' ', held)) + "\">";
        }

        var field = new StringBuilder("<fieldset class=\"scopes\"><legend>")
            .Append(_text[AdminText.RolePermissionsChoose]).Append("</legend>");

        // Ordinal, like every permission comparison: `Docs_Read` ticked as `docs_read` would be the
        // capitalised near-miss shipping through a form.
        var offered = _permissions
            .Concat(held.Where(p => !_permissions.Contains(p, StringComparer.Ordinal)))
            .ToArray();

        foreach (var permission in offered)
        {
            field.Append("<label><input type=\"checkbox\" name=\"permissions\" value=\"")
                .Append(Encode(permission)).Append('"')
                .Append(held.Contains(permission, StringComparer.Ordinal) ? " checked" : string.Empty)
                .Append("> <code>").Append(Encode(permission)).Append("</code></label>");
        }

        return field.Append("</fieldset>").ToString();
    }

    /// <summary>
    /// How a service account's scopes are chosen, when it is created and when they are changed.
    /// </summary>
    /// <param name="supported">
    /// What the server publishes, or <see langword="null"/> when this app could not find out.
    /// </param>
    /// <param name="held">
    /// The scopes an existing service account holds, ticked. Empty on the create form, where
    /// nothing is chosen yet.
    /// </param>
    /// <remarks>
    /// <para>
    /// <b>Checkboxes, and this is the one place on the page where a closed list is right.</b> The
    /// role beside it is a free-text box with a <c>datalist</c> because the server treats a role as
    /// an opaque string and a dropdown would invent a rule it does not have. Scopes are the other
    /// case: <c>scopes_supported</c> is documented as every scope the server will issue, and the
    /// authorize pipeline refuses anything outside it. Offering a box to type into was offering a
    /// way to mint a credential that obtains a token and is then refused by every resource server -
    /// which is the empty-scope failure the server already refuses, arriving one typo later and
    /// looking like it worked.
    /// </para>
    /// <para>
    /// <b>Nothing is filtered out.</b> <c>openid</c> and <c>offline_access</c> do nothing for a
    /// grant that returns no id token and no refresh token, and dropping them would still be this
    /// app deciding what a service account may hold - the mistake the role field documents, made
    /// about scopes instead. They are inert rather than harmful, so they are offered.
    /// </para>
    /// <para>
    /// Falling back to the free-text box when the list is unknown is what keeps a discovery failure
    /// from taking the create form with it. An empty list renders the same way for the same reason:
    /// a document that omits <c>scopes_supported</c> has not said there are none.
    /// </para>
    /// </remarks>
    private string ScopeField(IReadOnlyList<string>? supported, IReadOnlyList<string>? held = null)
    {
        held ??= [];

        if (supported is not { Count: > 0 })
        {
            return "<label for=\"scopes\">" + _text[AdminText.ServiceAccountScopes] + "</label>"
                + "<input id=\"scopes\" name=\"scopes\" value=\"" + Encode(string.Join(' ', held)) + "\">";
        }

        var field = new StringBuilder("<fieldset class=\"scopes\"><legend>")
            .Append(_text[AdminText.ServiceAccountScopesChoose]).Append("</legend>");

        // A scope the service account holds and the server no longer publishes is still drawn,
        // ticked - the same union the role and permission pickers make. The form posts the whole
        // set, so a held scope left off the list would be dropped by ticking an unrelated box.
        // Ordinal, like every scope comparison.
        var offered = supported
            .Concat(held.Where(h => !supported.Contains(h, StringComparer.Ordinal)));

        foreach (var scope in offered)
        {
            // The value and the visible text are the same string, and it is shown as code rather
            // than prose: this is the literal an operator will later find in a service's
            // configuration, so it has to be readable as one.
            field.Append("<label><input type=\"checkbox\" name=\"scopes\" value=\"")
                .Append(Encode(scope)).Append('"')
                .Append(held.Contains(scope, StringComparer.Ordinal) ? " checked" : string.Empty)
                .Append("> <code>")
                .Append(Encode(scope)).Append("</code></label>");
        }

        // Inside the fieldset, because it is about the set rather than about the form, and outside
        // any label for the reason the note beside every other checkbox on this page is.
        return field
            .Append("<p class=\"field-note\">")
            .Append(_text[AdminText.ServiceAccountScopesRequired]).Append("</p>")
            .Append("</fieldset>")
            .ToString();
    }

    /// <inheritdoc />
    public string RenderNewAccount(NewAccountViewModel model)
    {
        ArgumentNullException.ThrowIfNull(model);

        var body = new StringBuilder(Back("/", AdminText.BackToAccounts))
            .Append("<h1>").Append(_text[AdminText.CreateAccount]).Append("</h1>");

        if (model.Error is { Length: > 0 })
        {
            body.Append("<p class=\"notice\" role=\"alert\">").Append(Encode(model.Error)).Append("</p>");
        }

        body.Append("<form method=\"post\" class=\"card\" action=\"/users/new\">")
            .Append(Hidden(model.Antiforgery))
            .Append("<label for=\"handle\">").Append(_text[AdminText.ColumnHandle])
            .Append("</label><input id=\"handle\" name=\"handle\" required>")
            .Append("<label for=\"email\">").Append(_text[AdminText.ColumnEmail])
            .Append("</label><input id=\"email\" name=\"email\" type=\"email\">")
            .Append(NewRoleField(model.Roles))
            // No password field, and its absence is the control: the API generates one and has no
            // parameter for anything else. A field here would be the first half of adding one there.
            //
            // The caveat is above the button it qualifies, and it used to be under it: "a password is
            // generated and shown once" is what an operator needs to know before pressing, and the
            // page after the press is the one place it is too late to learn it.
            .Append("<p class=\"field-note\">").Append(_text[AdminText.CreateCaveat]).Append("</p>")
            .Append("<button type=\"submit\" class=\"primary\">")
            .Append(_text[AdminText.Create]).Append("</button></form>")
            .Append(RoleDatalist());

        return Wrap(
            AdminPageKind.NewAccount, _text.Plain(AdminText.CreateAccount), body.ToString(),
            model.OperatorName, model.Antiforgery);
    }

    /// <inheritdoc />
    public string RenderAudit(AuditViewModel model)
    {
        ArgumentNullException.ThrowIfNull(model);

        var body = new StringBuilder("<h1>").Append(_text[AdminText.NavAudit]).Append("</h1>")
            .Append("<div class=\"table-wrap\"><table class=\"audit\"><thead><tr><th>")
            .Append(_text[AdminText.ColumnWhen])
            .Append("</th><th>").Append(_text[AdminText.ColumnActor])
            .Append("</th><th>").Append(_text[AdminText.ColumnAction])
            .Append("</th><th>").Append(_text[AdminText.ColumnTarget])
            .Append("</th><th>").Append(_text[AdminText.ColumnOutcome])
            .Append("</th><th>").Append(_text[AdminText.ColumnDetail])
            .Append("</th></tr></thead><tbody>");

        var listed = 0;

        if (model.Entries.ValueKind is JsonValueKind.Array)
        {
            foreach (var entry in model.Entries.EnumerateArray())
            {
                listed++;

                var outcome = Text(entry, "outcome");

                // The outcome rides in an attribute as well as in the cell, because it is the column
                // this table is scanned for and the value is the API's word rather than one of ours.
                // A class built from it would be a class name chosen by another process; an
                // attribute is a value a sheet may match or ignore, and one it has never heard of
                // matches nothing and renders as plain text.
                //
                // The action is a literal an operator searches logs for, so it is shown as one.
                body.Append("<tr><td class=\"when\">").Append(Encode(Moment(Text(entry, "at"))))
                    .Append("</td><td>").Append(Encode(Text(entry, "actor_kind")))
                    .Append("</td><td><code>").Append(Encode(Text(entry, "action")))
                    .Append("</code></td><td>").Append(Encode(Text(entry, "target_handle")))
                    .Append("</td><td><span class=\"outcome\" data-outcome=\"").Append(Encode(outcome))
                    .Append("\">").Append(Encode(outcome))
                    .Append("</span></td><td>").Append(Encode(Text(entry, "detail")))
                    .Append("</td></tr>");
            }
        }

        body.Append("</tbody></table></div>");

        // The same rule as the accounts list: an empty answer is said, and only when it was a list.
        if (listed == 0 && model.Entries.ValueKind is JsonValueKind.Array)
        {
            body.Append("<p class=\"empty\">").Append(_text[AdminText.AuditNone]).Append("</p>");
        }

        return Wrap(
            AdminPageKind.Audit, _text.Plain(AdminText.NavAudit), body.ToString(),
            model.OperatorName, model.Antiforgery);
    }

    /// <inheritdoc />
    /// <remarks>
    /// <para>
    /// <b>A list that only reads, and every row leads to where the changing is done.</b> A service
    /// account is created, rotated and deleted on its owner's page, because what it may do is
    /// bounded by that owner's roles and the place to decide it is beside them. What that page
    /// could not answer is the question asked of the whole directory - which machine credentials
    /// exist at all - short of opening every account in turn.
    /// </para>
    /// <para>
    /// <b>The owner's roles are a column</b>, for the same reason they are stated beside the create
    /// button: a service account can do whatever its account can, so a row without them shows a
    /// credential and hides its reach.
    /// </para>
    /// <para>
    /// <b>Nothing on this page is a credential</b>, and nothing here can produce one. The server
    /// keeps a digest, and the one render that shows the value is the response to creating or
    /// rotating it.
    /// </para>
    /// </remarks>
    public string RenderServiceAccounts(ServiceAccountsViewModel model)
    {
        ArgumentNullException.ThrowIfNull(model);

        var body = new StringBuilder("<h1>").Append(_text[AdminText.NavServiceAccounts]).Append("</h1>")
            .Append("<p class=\"field-note\">").Append(_text[AdminText.ServiceAccountsIntro]).Append("</p>");

        // Before the table rather than under it, because it qualifies every row and the absence
        // of rows alike: a list that may be missing entries must say so before it is read.
        if (model.Incomplete)
        {
            body.Append("<p class=\"notice\" role=\"alert\">")
                .Append(_text[AdminText.ServiceAccountsIncomplete]).Append("</p>");
        }

        body.Append("<div class=\"table-wrap\"><table class=\"service-accounts\"><thead><tr><th>")
            .Append(_text[AdminText.ColumnHandle])
            .Append("</th><th>").Append(_text[AdminText.ColumnClientId])
            .Append("</th><th>").Append(_text[AdminText.ColumnScopes])
            .Append("</th><th>").Append(_text[AdminText.ColumnRole])
            .Append("</th><th>").Append(_text[AdminText.ColumnState])
            .Append("</th></tr></thead><tbody>");

        var listed = 0;

        if (model.Entries.ValueKind is JsonValueKind.Array)
        {
            foreach (var entry in model.Entries.EnumerateArray())
            {
                var account = entry.ValueKind is JsonValueKind.Object
                    && entry.TryGetProperty("service_account", out var held)
                    && held.ValueKind is JsonValueKind.Object
                        ? held
                        : default;

                // An entry with no service account in it is not a row. The app that assembles this
                // list only adds accounts that hold one; a replacement that passes every account
                // through must not get a table of blanks.
                if (account.ValueKind is not JsonValueKind.Object)
                {
                    continue;
                }

                listed++;

                var handle = Text(entry, "handle");

                body.Append("<tr><td><a href=\"/users/").Append(Encode(Uri.EscapeDataString(handle)))
                    .Append("#service-account\">").Append(Encode(handle)).Append("</a></td><td><code>")
                    .Append(Encode(Text(account, "client_id"))).Append("</code></td><td>")
                    .Append(Chips(Texts(account, "scopes")))
                    .Append("</td><td>").Append(Chips(Texts(entry, "role")))
                    .Append(_adminRoles is not null
                        && Texts(entry, "role").Any(r => _adminRoles.Contains(r, StringComparer.Ordinal))
                            ? " <span class=\"admin-badge\">" + _text[AdminText.AdminBadge] + "</span>"
                            : string.Empty)

                    // The same marker an account carries, because it is the same question: may
                    // this thing obtain a token. `enabled` absent reads as disabled, which is the
                    // direction to be wrong in for a credential.
                    .Append("</td><td>").Append(State(!Flag(account, "enabled")))
                    .Append("</td></tr>");
            }
        }

        body.Append("</tbody></table></div>");

        // Three answers, not two. "None" is said only when the list was a list and the walk was
        // complete; an incomplete walk has already said what it is above.
        if (listed == 0 && !model.Incomplete && model.Entries.ValueKind is JsonValueKind.Array)
        {
            body.Append("<p class=\"empty\">").Append(_text[AdminText.ServiceAccountsNone]).Append("</p>");
        }

        return Wrap(
            AdminPageKind.ServiceAccounts, _text.Plain(AdminText.NavServiceAccounts), body.ToString(),
            model.OperatorName, model.Antiforgery);
    }

    /// <inheritdoc />
    /// <remarks>
    /// <para>
    /// <b>Everything on one page, and every role editable in place.</b> A realm has a handful of
    /// roles and the reason to open this page is to compare what they stand for - which a list
    /// linking to a detail page each cannot do, and which is the question somebody is asking when
    /// they wonder why an account can do something.
    /// </para>
    /// <para>
    /// <b>The id has no box.</b> It is what every token carries and what a resource server matches
    /// on, so it is chosen once; the API offers no way to change it either. The page says so where
    /// the box would have been, because a field with nothing beside it reads as unfinished rather
    /// than as decided.
    /// </para>
    /// <para>
    /// <b>Permissions are typed, not ticked</b> - the opposite of the service account's scopes, and
    /// for the reason that made those checkboxes right. A scope is in <c>scopes_supported</c> and
    /// the authorize pipeline enforces it, so a closed list matches a real rule. A permission is the
    /// resource server's word, stored here and never interpreted, and this server publishes no list
    /// of them. Offering one would be inventing a vocabulary on the deployment's behalf.
    /// </para>
    /// </remarks>
    public string RenderRoles(RolesViewModel model)
    {
        ArgumentNullException.ThrowIfNull(model);

        var hidden = Hidden(model.Antiforgery);
        var body = new StringBuilder(Notice(model.Notice));

        body.Append("<h1>").Append(_text[AdminText.NavRoles]).Append("</h1>")

            // Once, at the top, rather than under every role. Both sentences are about how this
            // page works rather than about any one role, and repeating them per role turned a page
            // with three roles into the same paragraph three times - which is how a caveat stops
            // being read.
            .Append("<p class=\"field-note\">").Append(_text[AdminText.RoleIdFixed]).Append("</p>")

            // Which note depends on whether a vocabulary was configured: "this server cannot offer
            // a list" is the truth without ADMIN_PERMISSIONS and a lie beside a list of checkboxes.
            .Append("<p class=\"field-note\">")
            .Append(_text[_permissions is null
                ? AdminText.RolePermissionsNote
                : AdminText.RolePermissionsListedNote]).Append("</p>");

        if (model.HoldersTruncated)
        {
            body.Append("<p class=\"field-note\">")
                .Append(_text[AdminText.RoleHoldersTruncated]).Append("</p>");
        }

        var roles = model.Roles.ValueKind is JsonValueKind.Array ? model.Roles
            : model.Roles.ValueKind is JsonValueKind.Object && model.Roles.TryGetProperty("roles", out var listed) ? listed
            : default;

        var any = false;

        if (roles.ValueKind is JsonValueKind.Array)
        {
            body.Append("<div class=\"roles\">");

            foreach (var role in roles.EnumerateArray())
            {
                any = true;
                body.Append(Role(role, hidden, model.Accounts, model.HoldersTruncated));
            }

            body.Append("</div>");
        }

        if (!any)
        {
            body.Append("<p class=\"field-note\">").Append(_text[AdminText.RolesNone]).Append("</p>");
        }

        // Open when there is nothing to list, closed otherwise. A realm with roles opens on the
        // list it came to read; a realm with none opens on the only thing it can do.
        body.Append("<details class=\"role new\"").Append(any ? string.Empty : " open").Append('>')
            .Append("<summary><span class=\"role-title\">")
            .Append(_text[AdminText.RoleCreate]).Append("</span></summary>")
            .Append("<div class=\"role-body\">")
            .Append("<form method=\"post\" action=\"/roles\">")
            .Append(hidden)
            .Append("<label for=\"new-id\">").Append(_text[AdminText.RoleNewId]).Append("</label>")
            .Append("<input id=\"new-id\" name=\"id\" value=\"\" required>")
            .Append("<p class=\"field-note\">").Append(_text[AdminText.RoleNewIdNote]).Append("</p>")
            .Append("<label for=\"new-name\">").Append(_text[AdminText.RoleName]).Append("</label>")
            .Append("<input id=\"new-name\" name=\"name\" value=\"\">")
            .Append("<p class=\"field-note\">").Append(_text[AdminText.RoleNameNote]).Append("</p>")
            .Append(PermissionsField("new", []))
            .Append("<button type=\"submit\" class=\"primary\">")
            .Append(_text[AdminText.RoleDefine]).Append("</button>")
            .Append("</form></div></details>");

        return Wrap(
            AdminPageKind.Roles, _text.Plain(AdminText.NavRoles), body.ToString(),
            model.OperatorName, model.Antiforgery);
    }

    /// <summary>One role: what it is, what it is called, who holds it, and how to remove it.</summary>
    /// <param name="role">The role, as the admin API returned it.</param>
    /// <param name="hidden">The antiforgery field, already rendered.</param>
    /// <param name="accounts">Every account, for the holder list - or undefined for silence.</param>
    /// <param name="holdersTruncated">Whether the holder walk stopped early.</param>
    private string Role(JsonElement role, string hidden, JsonElement accounts, bool holdersTruncated = false)
    {
        var id = Text(role, "id");
        var action = "/roles/" + Uri.EscapeDataString(id);

        // Ordinal, matching AdminRoleScopePolicy on the authorization server. A case-insensitive
        // match here would warn about a role the server does not privilege, or stay silent about one
        // it does - and this is the page with a delete button on it.
        var administers = _adminRoles is not null && _adminRoles.Contains(id, StringComparer.Ordinal);

        // Who holds this role, read with the same Texts(user, "role") the accounts list uses, so
        // the two pages cannot disagree about what an account holds. Null when the accounts were
        // not fetched - which renders as silence, never as "nobody".
        var holders = accounts.ValueKind is JsonValueKind.Array
            ? accounts.EnumerateArray()
                .Where(user => Texts(user, "role").Contains(id, StringComparer.Ordinal))
                .Select(user => Text(user, "handle"))
                .Where(handle => handle.Length > 0)
                .ToArray()
            : null;

        // ── the row, which is all most visits need ─────────────────────────────
        //
        // Everything an operator came to compare is here and nothing is behind a click: the id, what
        // it is called, and what it stands for. The forms are inside the disclosure because editing
        // is the rarer thing, and three expanded roles is a page nobody scrolls.
        var body = new StringBuilder("<details class=\"role\"><summary>")
            .Append("<code>").Append(Encode(id)).Append("</code>")
            .Append("<span class=\"role-title\">").Append(Encode(Text(role, "name"))).Append("</span>");

        // On the summary rather than only inside, because a warning behind a disclosure triangle is
        // a warning nobody reads. The badge is the accounts list's own - one term for one concept -
        // and the sentence it stands for is still in the body, next to the button it is about.
        if (administers)
        {
            body.Append("<span class=\"admin-badge\">").Append(_text[AdminText.AdminBadge]).Append("</span>");
        }

        // The count rides on the row - the groups question is "who is in what", asked across all
        // roles at once. Only when there is somebody: a zero here would be a claim, and the body
        // states the empty case in a full sentence instead.
        if (holders is { Length: > 0 })
        {
            body.Append("<span class=\"role-count\">")
                .Append(_text.Format(
                    AdminText.RoleHolderCount,
                    holders.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)))
                .Append("</span>");
        }

        body.Append("<span class=\"perms\">");

        foreach (var permission in Texts(role, "permissions"))
        {
            body.Append("<code>").Append(Encode(permission)).Append("</code>");
        }

        body.Append("</span></summary><div class=\"role-body\">");

        if (administers)
        {
            body.Append("<p class=\"field-note administers\">")
                .Append(_text[AdminText.RoleAdminWarning]).Append("</p>");
        }

        // Holders, spelled out where the buttons are. Absent accounts render nothing - "no account
        // holds this role" is only ever said when the walk actually saw the whole directory's page.
        if (holders is not null)
        {
            // When the walk stopped early "nobody" is not known, so nothing is said here.
            if (holders.Length == 0 && !holdersTruncated)
            {
                body.Append("<p class=\"field-note\">")
                    .Append(_text[AdminText.RoleHoldersNone]).Append("</p>");
            }
            else if (holders.Length > 0)
            {
                body.Append("<p class=\"field-note\">").Append(_text[AdminText.RoleHolders]).Append(' ');

                for (var i = 0; i < holders.Length; i++)
                {
                    if (i > 0)
                    {
                        body.Append(", ");
                    }

                    body.Append("<a href=\"/users/").Append(Encode(Uri.EscapeDataString(holders[i])))
                        .Append("\">").Append(Encode(holders[i])).Append("</a>");
                }

                body.Append("</p>");
            }
        }

        return body
            .Append("<form method=\"post\" action=\"").Append(Encode(action)).Append("\">")
            .Append(hidden)
            .Append("<label for=\"name-").Append(Encode(id)).Append("\">")
            .Append(_text[AdminText.RoleName]).Append("</label>")
            .Append("<input id=\"name-").Append(Encode(id)).Append("\" name=\"name\" value=\"")
            .Append(Encode(Text(role, "name"))).Append("\">")
            .Append(PermissionsField(id, Texts(role, "permissions")))
            .Append("<button type=\"submit\" class=\"primary\">")
            .Append(_text[AdminText.Apply]).Append("</button>")
            .Append("</form>")

            // `danger` rather than a stylesheet matching the action's suffix, which is how the one
            // irreversible operation on the account page is currently found. A renderer saying which
            // of its buttons destroys something is the durable half of that: a deployment restyling
            // this app should not have to know which URLs happen to end in a verb.
            //
            // Two presses, like every other operation here that cannot be taken back: the caveat,
            // then a button that only opens the one that deletes. It was a single button under the
            // form that renames the role, one row away from "Apply".
            .Append("<div class=\"op danger\"><p class=\"field-note\">")
            .Append(_text[AdminText.RoleDeleteCaveat]).Append("</p>")
            .Append(Confirm(
                _text[AdminText.RoleDelete],
                "<form method=\"post\" class=\"danger\" action=\"" + Encode(action) + "/delete\">" + hidden))
            .Append("</div></div></details>")
            .ToString();
    }

    /// <inheritdoc />
    /// <remarks>
    /// <para>
    /// <b>Nothing on this page has happened yet, and the page says so first.</b> Each row is a change an
    /// agent asked for and may not make itself; approving carries it out as the operator, rejecting
    /// discards it. Approve is the two-press confirmation every irreversible operation here uses, because
    /// the changes that arrive here are the ones that raise a privilege or mint a credential.
    /// </para>
    /// <para>
    /// The client that asked is shown on every row, because it is the one fact that says where the request
    /// came from - and the server refuses an approval from that same client, so it is also why this page
    /// is the place to decide.
    /// </para>
    /// </remarks>
    public string RenderProposals(ProposalsViewModel model)
    {
        ArgumentNullException.ThrowIfNull(model);

        var hidden = Hidden(model.Antiforgery);

        var body = new StringBuilder("<h1>").Append(_text[AdminText.NavProposals]).Append("</h1>")
            .Append("<p class=\"field-note\">").Append(_text[AdminText.ProposalsIntro]).Append("</p>");

        var rows = new StringBuilder();
        var listed = 0;

        if (model.Proposals.ValueKind is JsonValueKind.Object
            && model.Proposals.TryGetProperty("proposals", out var proposals)
            && proposals.ValueKind is JsonValueKind.Array)
        {
            foreach (var proposal in proposals.EnumerateArray())
            {
                var id = Text(proposal, "id");

                // A row with no id has nothing to approve; drawing its buttons would post to nowhere.
                if (id.Length == 0)
                {
                    continue;
                }

                listed++;

                var path = "/proposals/" + Encode(Uri.EscapeDataString(id));

                rows.Append("<tr><td><code>").Append(Encode(Text(proposal, "action"))).Append("</code></td><td>")
                    .Append(Encode(Text(proposal, "target"))).Append("</td><td>")
                    .Append(Details(proposal)).Append("</td><td><code>")
                    .Append(Encode(Text(proposal, "proposed_by_client"))).Append("</code></td><td>")
                    .Append(Encode(Moment(Text(proposal, "expires_at")))).Append("</td><td class=\"ops\">")
                    .Append("<div class=\"op\"><p>").Append(_text[AdminText.ProposalApproveCaveat]).Append("</p>")
                    .Append(Confirm(_text[AdminText.ProposalApprove], "<form method=\"post\" action=\"" + path + "/approve\">" + hidden))
                    .Append("</div><form method=\"post\" class=\"danger\" action=\"").Append(path).Append("/reject\">")
                    .Append(hidden).Append("<button type=\"submit\">").Append(_text[AdminText.ProposalReject])
                    .Append("</button></form></td></tr>");
            }
        }

        if (listed == 0)
        {
            body.Append("<p class=\"empty\">").Append(_text[AdminText.ProposalsNone]).Append("</p>");
        }
        else
        {
            body.Append("<div class=\"table-wrap\"><table class=\"proposals\"><thead><tr><th>")
                .Append(_text[AdminText.ColumnChange]).Append("</th><th>")
                .Append(_text[AdminText.ColumnTarget]).Append("</th><th>")
                .Append(_text[AdminText.ColumnDetails]).Append("</th><th>")
                .Append(_text[AdminText.ColumnAskedBy]).Append("</th><th>")
                .Append(_text[AdminText.ColumnExpires]).Append("</th><th></th></tr></thead><tbody>")
                .Append(rows).Append("</tbody></table></div>");
        }

        return Wrap(
            AdminPageKind.Proposals, _text.Plain(AdminText.NavProposals), body.ToString(),
            model.OperatorName, model.Antiforgery);
    }

    /// <inheritdoc />
    /// <remarks>
    /// A credential the approval minted - a service account's secret or a generated password - is in the
    /// approving response and nowhere else, so this page is the only time anybody sees it, in the same
    /// card a freshly issued secret or password gets everywhere else in this app.
    /// </remarks>
    public string RenderProposalApproved(ProposalApprovedViewModel model)
    {
        ArgumentNullException.ThrowIfNull(model);

        var proposal = model.Approved.ValueKind is JsonValueKind.Object
            && model.Approved.TryGetProperty("proposal", out var held)
                ? held
                : default;

        var body = new StringBuilder("<h1>").Append(_text[AdminText.ProposalApprovedTitle]).Append("</h1>")
            .Append("<p><code>").Append(Encode(Text(proposal, "action"))).Append("</code> ")
            .Append(Encode(Text(proposal, "target"))).Append(' ').Append(Details(proposal)).Append("</p>");

        var clientId = Text(model.Approved, "client_id");
        var secret = Text(model.Approved, "client_secret");
        var password = Text(model.Approved, "password");

        if (secret.Length > 0 || password.Length > 0)
        {
            body.Append("<div class=\"secret-card\"><p class=\"notice\" role=\"alert\">")
                .Append(_text[AdminText.ProposalCredentialOnlyTime]).Append("</p>");

            if (clientId.Length > 0)
            {
                body.Append("<p>").Append(Copyable("proposal-client-id", clientId, secret: false)).Append("</p>");
            }

            body.Append("<p class=\"secret\">")
                .Append(Copyable("proposal-credential", secret.Length > 0 ? secret : password, secret: true))
                .Append("</p><script src=\"").Append(ClipboardScript).Append("\" defer></script></div>");
        }

        body.Append("<p><a href=\"/proposals\">").Append(_text[AdminText.BackToProposals]).Append("</a></p>");

        return Wrap(
            AdminPageKind.ProposalApproved, _text.Plain(AdminText.ProposalApprovedTitle), body.ToString(),
            model.OperatorName, model.Antiforgery);
    }

    /// <summary>A proposal's payload as chips: the role it names, the scopes or permissions it lists.</summary>
    private static string Details(JsonElement proposal)
    {
        if (proposal.ValueKind is not JsonValueKind.Object
            || !proposal.TryGetProperty("payload", out var payload)
            || payload.ValueKind is not JsonValueKind.Object)
        {
            return string.Empty;
        }

        var parts = new List<string>();

        foreach (var field in payload.EnumerateObject())
        {
            var values = field.Value.ValueKind switch
            {
                JsonValueKind.String => [field.Value.GetString()!],
                JsonValueKind.Array => [.. field.Value.EnumerateArray()
                    .Where(v => v.ValueKind is JsonValueKind.String).Select(v => v.GetString()!)],
                _ => (IReadOnlyList<string>)[],
            };

            parts.Add("<span class=\"field-note\">" + Encode(field.Name) + "</span> " + Chips(values));
        }

        return string.Join(' ', parts);
    }

    /// <inheritdoc />
    public string RenderPassword(PasswordViewModel model)
    {
        ArgumentNullException.ThrowIfNull(model);

        // The same card as a freshly minted client secret, because it is the same situation: a
        // credential that exists in one response, that nothing can produce again, and that the
        // reader is about to move somewhere else by hand. It was a bare <p> and the operator was
        // selecting a generated password across a line break.
        var body =
            $"""
             <h1>{_text.Format(AdminText.NewPasswordHeading, Encode(model.Handle))}</h1>
             <div class="secret-card">
               <p class="notice" role="alert">{_text[AdminText.NewPasswordOnlyTime]}</p>
               <p class="secret">{Copyable("new-password", model.Password, secret: true)}</p>
               <script src="{ClipboardScript}" defer></script>
             </div>
             <p><a href="/users/{Encode(Uri.EscapeDataString(model.Handle))}">{_text[AdminText.BackToAccount]}</a></p>
             """;

        return Wrap(
            AdminPageKind.Password, _text.Plain(AdminText.NewPasswordTitle), body,
            model.OperatorName, model.Antiforgery);
    }

    /// <summary>
    /// <inheritdoc cref="IAdminRenderer.RenderRefusal" path="/summary"/>
    /// </summary>
    /// <param name="model">The refusal, in the API's own words.</param>
    /// <remarks>
    /// <para>
    /// <b>The refusal itself is not translated here, and that is deliberate.</b> The API's own
    /// <c>error_description</c> is printed rather than a sentence composed in this app: those
    /// sentences were written to name the rule that was broken - "<c>users:write</c> is not one of
    /// this token's scopes" - and a friendlier paraphrase would lose the part an operator acts on. They
    /// belong to the authorization server, and it is the thing that should learn to say them in
    /// another language; a lookup table here could only ever cover the refusals that existed when it
    /// was written.
    /// </para>
    /// <para>
    /// So a Vietnamese deployment gets this page's own words in Vietnamese around a refusal that may
    /// still be English. That is the per-string fallback working rather than failing - the
    /// alternative is losing the sentence that says what to do next.
    /// </para>
    /// </remarks>
    public string RenderRefusal(RefusalViewModel model)
    {
        ArgumentNullException.ThrowIfNull(model);
        ArgumentNullException.ThrowIfNull(model.Result);

        var body = new StringBuilder("<h1>").Append(_text[AdminText.RefusedHeading]).Append("</h1>")
            .Append("<p class=\"notice\" role=\"alert\">")
            .Append(model.Result.Description is { Length: > 0 } said
                ? Encode(said)
                : _text[AdminText.RefusedUnexplained])
            .Append("</p><p><code>")
            .Append(Encode(model.Result.Error
                ?? ((int)model.Result.Status).ToString(CultureInfo.InvariantCulture)))
            .Append("</code></p><p><a href=\"/\">").Append(_text[AdminText.BackToAccounts])
            .Append("</a></p>");

        return Wrap(
            AdminPageKind.Refused, _text.Plain(AdminText.RefusedTitle), body.ToString(),
            model.OperatorName, model.Antiforgery);
    }

    /// <summary>
    /// Hand a page to the layout, and check the layout kept it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A layout has exactly one way to lose the page, which is to leave <see cref="AdminPage.Body"/>
    /// out - so unlike a renderer's many ways, that one is checkable, and checking it is cheap
    /// enough to do on every render. Serving an empty document is a page an operator reports as
    /// "the admin UI is broken" with nothing in any log; throwing names the layout and the page.
    /// </para>
    /// <para>
    /// A weaker guarantee than the same check on the authorization server, and worth saying so: there
    /// the body carries what <c>N-14</c> requires, so a dropped body is a security failure that looks
    /// like a working page. Here it is only ever a blank one.
    /// </para>
    /// </remarks>
    private string Wrap(
        AdminPageKind kind, string title, string body, string? operatorName, AntiforgeryTokens antiforgery)
    {
        var page = new AdminPage
        {
            Kind = kind,
            Title = title,
            Body = body,
            OperatorName = operatorName,
            Antiforgery = antiforgery,
        };

        var document = _layout.Wrap(page);

        return document is not null && document.Contains(body, StringComparison.Ordinal)
            ? document
            : throw new InvalidOperationException(
                $"{_layout.GetType().Name}.Wrap did not include the page body for {kind}. A layout must "
                + "write AdminPage.Body into the document verbatim — it is already-encoded markup, and "
                + "the page is empty without it.");
    }

    /// <summary>
    /// What just happened, as a banner - or nothing.
    /// </summary>
    /// <param name="key">
    /// One of <see cref="AdminText.NoticeKeys"/>, straight off the query string. Anything else,
    /// including <see langword="null"/>, is no banner.
    /// </param>
    /// <param name="value">
    /// The <c>{0}</c> of the two notices that have one - a count, or the handle an account used to
    /// have. Encoded here; it is query-string text like the key.
    /// </param>
    /// <remarks>
    /// <para>
    /// <b>The membership test is the security property, and it has to come first.</b> This argument
    /// arrives from a link, so before the change it was arbitrary text reflected into this app's own
    /// banner - encoded, so never an injection, and still a sentence a reader takes as their console
    /// speaking to them. Matching it against a closed set means a crafted link chooses which of six
    /// sentences appears and cannot write a seventh. Echoing an unrecognised key, or handing one to
    /// <see cref="AdminText"/> to see what comes back, hands the channel straight back.
    /// </para>
    /// <para>
    /// It is also what keeps a bad link from being a 500: <see cref="AdminText.Plain"/> throws for a
    /// key it does not know, on purpose, and asking it about a string somebody else wrote is exactly
    /// the misuse that documents. <see cref="AdminText.Keys"/> would answer the question and answer
    /// it too generously - every sentence on these pages is in it, so a link could hoist a
    /// credential warning over a page with no credential on it.
    /// </para>
    /// <para>
    /// A notice whose value did not arrive renders nothing rather than a sentence with a visible
    /// <c>{0}</c> in it. The placeholder is the tell: <see cref="AdminText.Format"/> always replaces
    /// it, so one still standing here means nobody supplied the count or the handle the sentence is
    /// about - a half-written notice, which is what a hand-typed URL produces.
    /// </para>
    /// </remarks>
    private string Notice(string? key, string? value = null)
    {
        if (key is not { Length: > 0 } || !AdminText.NoticeKeys.Contains(key))
        {
            return string.Empty;
        }

        var sentence = value is { Length: > 0 } ? _text.Format(key, Encode(value)) : _text[key];

        return sentence.Contains("{0}", StringComparison.Ordinal)
            ? string.Empty
            : "<p class=\"notice\">" + sentence + "</p>";
    }

    /// <summary>The way back to the page this one was reached from, above the heading.</summary>
    /// <param name="href">A constant path. Never a value from the request.</param>
    /// <param name="key">The link's sentence, in <see cref="AdminText"/>.</param>
    /// <remarks>
    /// The account page and the create form had no way back at all except the navigation rail, and
    /// the rail's "Accounts" is the same destination only by coincidence of there being one list.
    /// A page reached from a row says where the row was.
    /// </remarks>
    private string Back(string href, string key) =>
        "<p class=\"back\"><a href=\"" + Encode(href) + "\">" + _text[key] + "</a></p>";

    /// <summary>Whether an account may sign in, as the marker both account pages draw.</summary>
    /// <remarks>
    /// Classed by which state it is, not just that it is one. "Active" and "disabled" are the two
    /// answers an operator scans for, and a stylesheet that can only find "the state" can mark
    /// neither of them. One method, so the list and the page it links to cannot come to disagree
    /// about what a disabled account looks like.
    /// </remarks>
    private string State(bool disabled) =>
        disabled
            ? "<span class=\"state disabled\">" + _text[AdminText.StateDisabled] + "</span>"
            : "<span class=\"state active\">" + _text[AdminText.StateActive] + "</span>";

    /// <summary>The roles an account holds, each as its own marked word.</summary>
    /// <remarks>
    /// Separated by a space as well as by markup, so the cell's text is still the space-separated
    /// list the patch form shows and posts - a reader comparing the two sees one value, and a page
    /// with no stylesheet reads exactly as it did.
    /// </remarks>
    private static string Chips(IReadOnlyList<string> roles) =>
        string.Join(' ', roles.Select(r => "<span class=\"role-chip\">" + Encode(r) + "</span>"));

    /// <summary>The antiforgery field, rendered.</summary>
    private static string Hidden(AntiforgeryTokens antiforgery) =>
        $"<input type=\"hidden\" name=\"{Encode(antiforgery.FieldName)}\" "
        + $"value=\"{Encode(antiforgery.Token)}\">";

    /// <summary>
    /// The roles that mean something, offered as suggestions.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A <c>datalist</c> rather than a <c>select</c>, which is the whole point: it suggests without
    /// constraining, so an operator can still type a role this app has never heard of - which the
    /// server allows and some deployment will want.
    /// </para>
    /// <para>
    /// It used to sit after <c>&lt;/main&gt;</c>, which put a form control in the shell and meant the
    /// shell had to be told the roles. It is content belonging to the inputs that reference it, so it
    /// moved inside. Measured rather than assumed, because <c>main</c> is a grid in the deployment's
    /// stylesheet and a new child could have taken a row: <c>grid-template-rows</c> is unchanged and
    /// every box on the page is at the same pixel, since a <c>datalist</c> is <c>display: none</c>
    /// and generates no box at all.
    /// </para>
    /// </remarks>
    private string RoleDatalist() =>
        _adminRoles is null
            ? string.Empty
            : "<datalist id=\"admin-roles\">"
              + string.Concat(_adminRoles.Select(r => $"<option value=\"{Encode(r)}\">"))
              + "</datalist>";

    /// <summary>
    /// What the role in the box currently means, said beside the box.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>A sentence and a datalist, not a select.</b> The server treats the role as an opaque string
    /// it never compares to a constant - <c>AdminAuthorization</c> says so, and turning a role into
    /// an entitlement is the deployment's job through <c>IScopeEntitlementPolicy</c>. A dropdown here
    /// would invent a validation rule the server does not have, and a deployment using a role this
    /// app was never told about could no longer set it. So the input stays free text, the datalist
    /// offers the roles that mean something, and this line says what the current value does.
    /// </para>
    /// <para>
    /// <b>Why it is here at all.</b> Typing <c>foundeur</c> into that box saves cleanly, returns no
    /// error, and silently removes the account from <c>ADMIN_ROLES</c> - the one field on this page
    /// whose value is a privilege decision was also the one with no feedback at all. Nothing
    /// downstream refuses it, because nothing downstream is supposed to: an unknown role is a
    /// legitimate thing for a directory to hold.
    /// </para>
    /// </remarks>
    private string RoleConsequence(string role)
    {
        if (_adminRoles is null)
        {
            return string.Empty;
        }

        // Ordinal, matching AdminRoleScopePolicy. A case-insensitive hint here would say an account
        // administers when the server says it does not, which is worse than saying nothing.
        var administers = role.Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .Any(r => _adminRoles.Contains(r, StringComparer.Ordinal));

        var list = string.Join(", ", _adminRoles.Select(Encode));

        return administers
            ? "<p class=\"field-note administers\">" + _text.Format(AdminText.RoleAdministers, list) + "</p>"
            : "<p class=\"field-note\">" + _text.Format(AdminText.RoleDoesNot, list) + "</p>";
    }

    /// <param name="handle">Whose account the form acts on.</param>
    /// <param name="verb">The endpoint's verb, which is also what the danger styling matches on.</param>
    /// <param name="hidden">The antiforgery field, already rendered.</param>
    /// <param name="label">Already encoded - it comes from <see cref="AdminText"/>.</param>
    /// <param name="caveat">Already encoded, same reason.</param>
    /// <param name="danger">
    /// Whether the operation cannot be undone. Said here rather than left for a stylesheet to work
    /// out from the action's last segment, which is how the two irreversible operations on this page
    /// used to be found - the same reason the role page's delete form has always carried the class.
    /// </param>
    /// <param name="confirm">
    /// Whether the operation takes two presses. See <see cref="Confirm"/> for which ones do.
    /// </param>
    /// <remarks>
    /// <b>No <see cref="AdminMarkup.Encode"/> on those two.</b> They arrive encoded from the text
    /// table, and encoding again is not harmless: the authorization server's renderer carries a
    /// comment about exactly this, where a second pass rendered <c>Café</c> as <c>Caf&amp;#233;</c>.
    /// Vietnamese is entirely made of characters that would go the same way.
    /// </remarks>
    private string Op(
        string handle, string verb, string hidden, string label, string caveat,
        bool danger = false, bool confirm = false)
    {
        var form = "<form method=\"post\"" + (danger ? " class=\"danger\"" : string.Empty)
            + " action=\"/users/" + Encode(Uri.EscapeDataString(handle)) + "/" + Encode(verb) + "\">";

        return confirm
            ? "<div class=\"op" + (danger ? " danger" : string.Empty) + "\"><p>" + caveat + "</p>"
                + Confirm(label, form + hidden) + "</div>"
            : form + hidden + "<button type=\"submit\">" + label + "</button><p>" + caveat + "</p></form>";
    }

    /// <summary>
    /// The second press of an operation that cannot be taken back.
    /// </summary>
    /// <param name="label">The operation's name, already encoded. On both buttons.</param>
    /// <param name="formStart">
    /// The opening <c>&lt;form&gt;</c> tag and its hidden fields, already rendered. This closes it.
    /// </param>
    /// <remarks>
    /// <para>
    /// <b>Anonymising an account, deleting a role and deleting a service account were each one
    /// press</b>, on a page where the button above them is "Apply" and a slip of the pointer is
    /// one row. Nothing asked, and none of the three can be undone. Rotating is here too: it is
    /// recoverable, but the old value stops working the moment the new one is issued, so whatever
    /// was using it is down until somebody pastes the new one.
    /// </para>
    /// <para>
    /// <b>A disclosure rather than a confirmation page or a script.</b> The first press opens it
    /// and the second is a real submit button inside a real form, so the confirmation works with
    /// no JavaScript and costs no round trip, and the policy header stays what it says. The
    /// account pages' "end every session" does this with a second request because that page has
    /// state to carry; these have none.
    /// </para>
    /// <para>
    /// The same label on both buttons, deliberately. A second word - "Confirm", "Yes" - would be a
    /// button that does not say what it does, on the one press that does it.
    /// </para>
    /// </remarks>
    private string Confirm(string label, string formStart) =>
        "<details class=\"confirm\"><summary>" + label + "</summary>"
        + formStart + "<p class=\"field-note\">" + _text[AdminText.ConfirmPrompt] + "</p>"
        + "<button type=\"submit\">" + label + "</button></form></details>";

    /// <summary>
    /// The roles the directory defines, read from the admin API's answer - or
    /// <see langword="null"/> when there was no answer to read.
    /// </summary>
    /// <remarks>
    /// Both shapes the listing has had, the same two <see cref="RenderRoles"/> accepts: a bare array
    /// and an object carrying one under <c>roles</c>. Anything else is "the server did not say",
    /// which is not the same as "it defines none" - an empty array is that, and it is returned as
    /// an empty list.
    /// </remarks>
    private static IReadOnlyList<(string Id, string Name)>? Defined(JsonElement roles)
    {
        var listed = roles.ValueKind is JsonValueKind.Array ? roles
            : roles.ValueKind is JsonValueKind.Object && roles.TryGetProperty("roles", out var inner) ? inner
            : default;

        return listed.ValueKind is JsonValueKind.Array
            ? [.. listed.EnumerateArray()
                .Select(r => (Id: Text(r, "id"), Name: Text(r, "name")))
                .Where(r => r.Id.Length > 0)]
            : null;
    }

    /// <summary>One role, as a choice: its id, what it is called, and whether it administers.</summary>
    private string RoleChoice(string type, string name, string id, string title, bool chosen) =>
        "<label><input type=\"" + type + "\" name=\"" + name + "\" value=\"" + Encode(id) + "\""
        + (chosen ? " checked" : string.Empty) + "> <code>" + Encode(id) + "</code>"
        + (title.Length > 0 ? " <span class=\"role-title\">" + Encode(title) + "</span>" : string.Empty)
        + (_adminRoles is not null && _adminRoles.Contains(id, StringComparer.Ordinal)
            ? " <span class=\"admin-badge\">" + _text[AdminText.AdminBadge] + "</span>"
            : string.Empty)
        + "</label>";

    /// <summary>
    /// Which roles an account holds: the directory's own roles to tick, or a box to type in.
    /// </summary>
    /// <param name="held">The roles the account holds now.</param>
    /// <param name="roles">The admin API's role listing, or undefined.</param>
    /// <remarks>
    /// <para>
    /// <b>A closed list, and it used to be a text box for a reason that stopped being true.</b> The
    /// box was kept on the argument that the server treats a role as an opaque string, so a picker
    /// would invent a rule it does not have. It has the rule now: <c>PATCH /admin/users</c> answers
    /// <c>409 no_such_role</c> for a role the directory does not define. So the box was a way to
    /// type a role one letter wrong and be refused, or - before that refusal existed - to save it
    /// and silently take an account out of every role it held. Ticking what exists cannot do
    /// either.
    /// </para>
    /// <para>
    /// <b>A held role the directory no longer lists is still drawn, ticked.</b> The same union the
    /// permission picker makes and for the same reason: this form posts every field it shows, so a
    /// role left off the list would be stripped by saving an unrelated change.
    /// </para>
    /// <para>
    /// <b>The box survives where the list could not be read.</b> A failed listing must not become a
    /// page on which no role can be set, and an older server that has no listing still accepts the
    /// space-separated string. The field name is <c>roles</c> either way, and
    /// <see cref="AdminForm.Roles"/> reads both shapes.
    /// </para>
    /// </remarks>
    private string RolesField(IReadOnlyList<string> held, JsonElement roles)
    {
        if (Defined(roles) is not { } defined)
        {
            return "<label for=\"role\">" + _text[AdminText.ColumnRole] + "</label>"
                + "<input id=\"role\" name=\"roles\" value=\"" + Encode(string.Join(' ', held))
                + "\" placeholder=\"" + _text[AdminText.PlaceholderClear] + "\""
                + (_adminRoles is not null ? " list=\"admin-roles\"" : string.Empty) + ">";
        }

        // Ordinal, like every role comparison in this app: `Founder` ticked as `founder` would be
        // the capitalised near-miss shipping through a form.
        var offered = defined
            .Concat(held
                .Where(h => !defined.Any(d => string.Equals(d.Id, h, StringComparison.Ordinal)))
                .Select(h => (Id: h, Name: string.Empty)))
            .ToArray();

        var field = new StringBuilder("<fieldset class=\"role-pick\"><legend>")
            .Append(_text[AdminText.ColumnRole]).Append("</legend>");

        if (offered.Length == 0)
        {
            // Nothing to tick is said rather than drawn as an empty box, with the way to fix it.
            return field.Append("<p class=\"field-note\">").Append(_text[AdminText.RolesNone])
                .Append(" <a href=\"/roles\">").Append(_text[AdminText.NavRoles]).Append("</a></p></fieldset>")
                .ToString();
        }

        foreach (var role in offered)
        {
            field.Append(RoleChoice(
                "checkbox", "roles", role.Id, role.Name, held.Contains(role.Id, StringComparer.Ordinal)));
        }

        return field.Append("</fieldset>").ToString();
    }

    /// <summary>
    /// The role a new account starts with: one of the directory's, or none.
    /// </summary>
    /// <param name="roles">The admin API's role listing, or undefined.</param>
    /// <remarks>
    /// One, because <c>POST /admin/users</c> takes one; a second role is given on the account's own
    /// page afterwards. "No role" is the first choice and the one already made, so an operator who
    /// touches nothing creates what the form used to create with its box left empty. The same
    /// fallback to a box as <see cref="RolesField"/>, for the same reason.
    /// </remarks>
    private string NewRoleField(JsonElement roles)
    {
        if (Defined(roles) is not { Count: > 0 } defined)
        {
            return "<label for=\"role\">" + _text[AdminText.ColumnRole] + "</label>"
                + "<input id=\"role\" name=\"role\""
                + (_adminRoles is not null ? " list=\"admin-roles\"" : string.Empty) + ">";
        }

        var field = new StringBuilder("<fieldset class=\"role-pick\"><legend>")
            .Append(_text[AdminText.ColumnRole]).Append("</legend>")
            .Append("<label><input type=\"radio\" name=\"role\" value=\"\" checked> ")
            .Append(_text[AdminText.RoleNoneOption]).Append("</label>");

        foreach (var role in defined)
        {
            field.Append(RoleChoice("radio", "role", role.Id, role.Name, chosen: false));
        }

        return field.Append("</fieldset>").ToString();
    }
}
