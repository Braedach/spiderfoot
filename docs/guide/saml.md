# SAML sign-in (under development)

People can sign in to SpiderFoot with an account at Microsoft Entra, Google Workspace, Authentik, Keycloak or another SAML 2.0
service. It is marked **under development**: the settings and the steps below may still change. It is off until an
administrator sets a provider up and turns it on, and signing in with a SpiderFoot username and password always works beside it.
If your service also offers OpenID Connect, you can use that instead.

| Service | Tested |
|---|---|
| Keycloak 26.4 | against a real server, in a browser |
| Authentik 2026.11 | against a real server, in a browser |
| Microsoft Entra | not yet: only answers written with Entra's attribute names |
| Google Workspace | not yet: only answers written the way its guide describes |

## Setting it up

You need an administrator account, and SpiderFoot must run with Redis (the standard stack does).

1. Open **Settings > Single Sign-On > Add Provider** and choose the protocol **SAML 2.0**.
2. **SpiderFoot address**: the address people open SpiderFoot at, for example `https://spiderfoot.example.com`. It is filled
   in with the address you are using now.
3. Enter the provider's **entity ID**, **sign-in URL** and **signing certificate** (where to find them is below). If the
   service only shows them after you have entered SpiderFoot's addresses, save any placeholder values in the first two and
   correct them afterwards; the certificate must be a real one.
4. Leave **Enabled** off and save. The provider's card now shows SpiderFoot's own **entity ID**, its **ACS URL** and a link to
   its **metadata file**. Enter these at the service.
5. Turn the provider on. Its button appears on the sign-in page. Try it in a private window, and stay signed in as
   administrator in the first one.

What SpiderFoot needs from every service: assertions signed with SHA-256 or stronger, not encrypted, and a user id
(NameID) that stays the same for a person. Signing starts at SpiderFoot's sign-in page; starting from the service's own app
page is not supported.

### Microsoft Entra

1. In the Entra admin center: **Enterprise applications > New application > Create your own application**, then *Integrate
   any other application you don't find in the gallery*.
2. **Single sign-on > SAML**. Under *Basic SAML Configuration*, **Identifier** is SpiderFoot's entity ID and **Reply URL**
   its ACS URL.
3. For SpiderFoot: **Microsoft Entra Identifier** is the entity ID, **Login URL** the sign-in URL, and **Certificate
   (Base64)** the signing certificate.
4. For roles by group: *Attributes & Claims > Add a group claim*. Entra normally sends a group's **object ID**, so enter
   that ID (not the name) in SpiderFoot. *Groups assigned to the application* keeps the list short; Entra sends no list at
   all for a person in very many groups.
5. **Users and groups**: assign the people who may sign in.

### Google Workspace

1. In the Admin console: **Apps > Web and mobile apps > Add app > Add custom SAML app**.
2. *Google Identity Provider details* shows the **SSO URL**, **Entity ID** and **Certificate** for SpiderFoot.
3. *Service provider details*: enter SpiderFoot's **ACS URL** (Google accepts only `https://`) and **Entity ID**. Leave
   **Signed response** off: Google then signs the assertion, which is what SpiderFoot checks.
4. *Attribute mapping*: send *Primary email* as `email`. For roles by group, add the groups under *Group membership* with the
   app attribute `groups`.
5. Turn the app on under **User access**. Google says a change can take up to 24 hours.

### Authentik

1. **Applications > Providers > Create > SAML Provider from Metadata**, with the metadata file from SpiderFoot's card.
2. Edit the new provider: choose a **Signing Certificate**, turn **Sign assertions** on and leave the encryption certificate
   empty.
3. Create an application that uses the provider.
4. The provider's page shows the **issuer**, the **SSO URL** and the certificate to download. The default attribute mappings
   work as they are, and groups are sent by name.

### Keycloak

1. **Clients > Import client**, with the metadata file from SpiderFoot's card.
2. In the new client's **Keys** tab, turn **Client signature required** off. Otherwise Keycloak answers "Invalid requester".
3. Under the client's dedicated scope, add mappers: a *User Property* mapper for `email` with the attribute name `email`,
   and a *Group list* mapper with the attribute name `groups`.
4. **Realm settings > SAML 2.0 Identity Provider Metadata** shows the `entityID`, the `X509Certificate` of the signing key
   and the address of `SingleSignOnService`.

## Accounts and roles

- **A new person becomes a viewer**, or gets the *default role* you choose. The default can not be administrator.
- **Only a group makes an administrator.** Enter its exact name (Entra: its object ID) in *Admin Group*. Other groups get a
  role in *Group → Role Mapping*. Once a group is named in either place the service decides the role at every sign-in: a
  person who leaves the group loses the role the next time they sign in, and a role set under Settings > Users does not last.
  Without groups, roles are set under Settings > Users as usual.
- **An account that already exists is not joined to a SAML sign-in**, even with the same email address. The person gets a
  second account, with a few characters added if the username is taken.
- **Allowed Domains** limits who may sign in by email domain. With **Auto-create users** off, only people who have signed in
  before can.
- These accounts have no SpiderFoot password, and an administrator cannot set one.
- Two-factor sign-in is the service's job for these accounts.
- **A person removed at the service keeps an open SpiderFoot session** until it ends (30 days, see
  [Sessions](accounts.md#sessions)). Disable the account under Settings > Users to end it at once. Signing out of SpiderFoot does
  not sign you out of the service.

## When it does not work

The sign-in page shows a short message. The reason is in the API's log, on a line that starts with `SAML`.

| Message or log line | What to do |
|---|---|
| the sign-in ended in another browser or at another address | open SpiderFoot at the address entered in the provider's settings, not by IP address or another name |
| took too long or was already used | start again from the sign-in page; a sign-in must be finished within ten minutes |
| `Signature validation failed` | the certificate in SpiderFoot is not the one the service signs with. When the service changes its key, paste the old and the new certificate one after the other |
| `not signed` | turn on signing of the *assertion* at the service |
| `The assertion is encrypted` | turn assertion encryption off at the service |
| `audience`, `recipient` or `destination` | the entity ID or ACS URL at the service differs from the one on the provider's card |
| `expired` or `not yet valid` | the clocks of the two servers differ |
| `sends a new user id every time` | set the NameID format at the service to persistent or email |
| `email domain is not allowed`, `auto-creation is disabled` | the provider's settings in SpiderFoot |
