# Organizations

> Commercial feature — additional organizations require a license that includes the `orgs` capability. The default org is always free. See [Commercial features](./index.md) for the licensing model.

Organizations let you run Forseti for more than one tenant: named orgs, per-org membership and invites, per-org branding, an org-scoped admin slice, and the OIDC `org` / `orgs` claims so your apps can do org-aware authorization.

Forseti is multi-org from the ground up. OSS ships exactly **one** org — the always-free Default org — and a commercial license unlocks the rest. There's no separate "single-tenant mode": the Default org is a real org and behaves like any other, so OSS users get a fully working single-tenant deployment with nothing stubbed out.

On the app side, [Stackpit](https://github.com/franzos/stackpit) (a self-hosted, single-binary Sentry alternative) is a first-class consumer of these claims: it maps your Forseti orgs and their owner/member roles straight into its own per-org access model, so SSO users land in the right org with the right role automatically. If you want to see the org claims doing real work in a downstream app, that's the reference pairing.

For app developers consuming org claims over OIDC, see the [integration guide](../integration-guide.md). For the implementation details, see [`dev/organizations-internals.md`](https://github.com/franzos/forseti/blob/master/docs/dev/organizations-internals.md).

## Free vs paid

| | OSS (unlicensed) | Business (`orgs` feature) |
|---|---|---|
| Default org | ✅ full read/write | ✅ |
| Additional orgs | ❌ create blocked | ✅ up to the license cap |
| Invites to Default org | ✅ | ✅ |
| Invites to named orgs | ❌ | ✅ |
| Org-scoped admin | n/a (only Default exists) | ✅ owners manage their own org |
| `org` / `orgs` OIDC claims | Default-only | full membership |

The maximum number of orgs comes from your license, not from config. Unlicensed deployments are capped at the single Default org; a license raises the cap to whatever it grants.

## Roles

Every membership is one of two roles:

- **Owner** — runs governance for the org: rename it, edit branding, invite and remove members, change member roles, delete the org, and use the [org-scoped admin surface](#org-scoped-admin) for it.
- **Member** — belongs to the org and gets it in their OIDC claims, but has read-only access to org-scoped resources.

An owner can change the org's name and its slug, the short name in URLs. Nobody else can take a slug your org gave up, not even after the org is deleted, because apps may give roles by it. Your own org can take its old slug back. `default` and names like `admin` or `login` aren't available. A name that contains a reserved word such as "Google" is refused; the word has to stand on its own, so "Factory" is fine although "ory" is reserved.

## Membership

Placement is never silent. There are three explicit ways into an org, plus one automatic "home" org for people who belong to none:

- **Invite** — into any org; the invitee must have a **verified** email (see [Invites](#invites)).
- **Domain auto-join** — an internal org that has proven it owns an email domain and opted into auto-join will offer anyone with a **verified** address at that domain a one-click prompt to join. No invite needed, but it is a prompt, not a silent join. A verified domain stays verified until it is removed from the org; Forseti doesn't check the proof again.
- **Public self-serve** — an external org's public page (`/o/<slug>`) lets anyone register and, once their email is **verified**, join it directly (see [Access modes](#access-modes)).

The **Default org is the home floor**: a user who belongs to no other org is automatically a member of it, and is moved out of it once they join a real org (and back in if they later leave their last one). Anyone whose email is on the operator's admin allowlist is always an **owner** of Default; everyone else is a **member**. If the allowlist is empty, Default has no owner (the same state in which the operator admin panel is inaccessible).

A user can belong to several orgs at once and switch between them from the org dropdown in the nav.

### When is a verified email required?

For every way into an org that a person takes themselves: domain auto-join (it trusts your email's domain, so that specific address has to be verified), accepting an invite (an invite link is a secret that could leak) and public self-serve. Sending is covered too: an owner needs a verified address to invite someone or to prove a domain by email, because that mail names them as the sender. Creating an org doesn't need one, and neither does the Default home floor, which is just your catch-all home.

## Invites

Owners add people to a named org by inviting them:

1. The owner opens the org's members page and invites an email address, choosing the role (owner or member) the invite grants. The owner's own address has to be verified; otherwise Forseti sends them to the verification page first and no invite is created.
2. Forseti emails the invitee a link. Invites expire after a configurable window (7 days by default). Invites need outbound mail configured: when the email can't be sent, no invite is created and the owner sees "Invite email could not be sent". Each org can send 100 invites an hour, and so can each person across all their orgs; the emails that prove a domain count towards the person's limit too. Your operator can change that number.
3. The invitee opens the link. If they're not signed in, they're walked through registration first; if they're signed in with the wrong email, a button signs them out and brings them back to the invite once they've signed in with the right one. Then they confirm and join. If they're already a member, an owner invite makes them an owner; a member invite never demotes an existing owner.

Only **verified** email addresses can accept an invite — the invitee must have confirmed their email with Forseti before they can join. A leaked or forwarded invite link can't be replayed once it's expired or already been accepted.

Owners see pending invites, with the role each grants, on the members page and can revoke any of them before it's accepted. Only the latest invite to an address works: inviting it again cancels the older ones once the new email is sent, and accepting one cancels the rest. Removing a person from the org cancels the pending invites to their verified addresses, so an old link doesn't bring them back, and the pending invites they sent; making an owner a member cancels the pending owner invites they sent. Deleting a person's account cancels every pending invite they sent, in all orgs.

## Teams

A team is a named subset of an org's members. Teams are a commercial feature everywhere, including the Default org: managing them requires a license with the Organizations capability.

Owners manage teams from the org's **Teams** page (`/settings/organization/teams`, or `/settings/organizations/<slug>/teams` for a named org). From there an owner can create a team, rename or delete it, and add or remove org members. A team name has at most 64 characters, like an org name. Only people who already belong to the org can be added to its teams.

Teams do two things:

- **Member visibility.** With the `same_group` member-visibility policy, members can see each other in the directory only when they share at least one team. Teams are how you carve up who sees whom.
- **Host scoping.** When you enroll a Linux host, you pick which org it belongs to and then scope it either to the whole org (any member may log in) or to one or more of that org's teams (only members of those teams may log in, and they're grouped together on the host). A host belongs to exactly one org, fixed at enrollment: you can change its team scope later, but not its org.

A team can't be deleted while a host is scoped to it; the Teams page names those hosts. The operator removes the team from each host's scope first.

A member's public profile page surfaces the teams they belong to, so people can see how they're organized. Owners viewing another member's profile see only the teams that sit in orgs they own. For Linux hosts, a member can see which hosts their own account can reach, and a Forseti operator can see the same for any account from the admin surface; org owners deliberately can't enumerate another org's reachable hosts.

## Branding

Each org can carry its own **theme, logo, and support email**. When set, these override the global `[brand]`, and the active org's theme white-labels the whole authenticated app — not just its login screen — so each tenant sees their own look. Owners edit this at `/settings/organization/branding`.

- **Theme** — a preset (`default`, `midnight`, or `cyberpunk`, each with an auto-derived dark mode) plus optional **brand colours** (primary, on-primary, secondary) entered as hex. The dark-mode palette is contrast-checked.
- **Logo** — either an **HTTPS URL** (private, loopback, and cloud-metadata addresses are rejected) or an **uploaded** image: PNG, JPEG, or WebP, up to 256 KB, validated by its magic bytes (not the declared type) and served by Forseti at `/branding/{slug}/logo`.
- **Support email** — a single well-formed address, shown on help and error pages.
- **Public login** — a toggle that publishes the org's landing page at `/o/{slug}` (see Access modes below).

## Access modes

Every non-Default org is **internal** by default: invite-only, no public presence. An owner can switch a named org to **external** (a licensed, Orgs-feature capability — the Default org can never be external), which unlocks self-serve public signup:

- A public landing page at `/o/<slug>`, themed with the org's branding, with a "Create an account" CTA.
- A `/join/confirm` flow: a visitor registers (or signs in) and explicitly confirms joining as a **member** — no invite needed. An unverified email is sent to verification first.

The `/o/<slug>` landing page also carries a "Sign in" link for any org with branding enabled, including internal ones (signing in doesn't carry the self-serve signup restriction, it just takes a returning member straight to a login pre-selected for their org). The "Create an account" CTA stays gated to external orgs with public login on; an unresolvable, internal, or disabled slug falls back to the plain, unbranded landing page either way, so the page never confirms that a given slug exists.

Switching to external automatically applies two defaults: the member directory is set to **administrators-only** and public login is turned on. The administrators-only directory is **hard-enforced** for external orgs — an owner cannot loosen it to a more open visibility policy while the org stays external, and an attempt to do so is rejected and recorded in the audit log. Switching back to internal lifts the restriction.

Both the public landing page and the registration flow are per-IP and globally rate-limited (see the [operator guide](../operator-guide.md#external-access-mode-public-self-serve) for the specifics and their limitations).

### Routing app logins into a specific org

An app wiring its OIDC login against Forseti can send its users straight into one of your orgs by adding `organization_id=<id-or-slug>` to its authorize request: hand the app's developer the org's id or slug and they do the rest; there's nothing to configure on your side. The parameter decides which org the user lands in, not which org's teams and role the app gets; that's a [setting on the app's client](#oidc-claims). What happens next depends on the org's access mode:

- **Public org** (external, public login on): a returning member is placed straight into that org, no prompt. A non-member, including someone signing up for the first time through that app, sees a one-time "Join `<Org>`?" confirmation before their login completes, so joining always happens as an explicit step, never silently. Once they've joined, they're never asked again.
- **Private org** (internal, or public login off): the pin has no effect for a non-member: they log in with whatever context they already have, and the only ways into the org remain an invite or (if enabled) domain auto-join. A private org can't be self-serve-joined through this parameter, regardless of what an app sends.

This is what lets an app like Stackpit brand its login for one tenant and have new signups land as members of that tenant automatically, without you minting an invite for every one of them. See the [integration guide](../integration-guide.md#active-org-selection-org-scope) for the parameter's app-developer-facing details.

## Org-scoped admin

An org owner gets a scoped slice of the admin surface for **their own org** without being a Forseti-wide operator. That lets a tenant owner manage their org's OAuth clients, resources, webhooks, and audit trail — filtered to that org, never anyone else's — while the global operator surface stays gated behind the operator's admin allowlist.

Owners open it at `/admin/clients?org=<slug>`; the org settings don't link to it, so hand them the address. Identities and sessions are operator-only, because an account can belong to several orgs; owners manage people on their org's members page. The Forseti operator continues to see the full, unfiltered surface.

**What the audit trail shows an owner.** `/admin/audit?org=<slug>` lists changes to the org's settings, branding, domains, members, invites and teams, resources registered to it, turned on or off, or deleted, undelivered webhooks an owner requeued or discarded, and every change to one of its OAuth clients, including one your operator made. Which org an operator selected for a client's claims isn't listed, only that its users' grants ended. The rows leave out what isn't the org's to know:

- No IP hash, user agent or request id, not even for the owner's own actions.
- The person who acted is named only while they're a member of the org. For an operator, or for someone who has left, that field is empty.
- Someone an action was done to is listed by account id. The row's own page shows their email, but only while they're a member. An invite keeps the address an owner sent it to.
- Nothing about SAML is listed, because those rows can name people from outside the org. That includes someone who joins through their first SAML sign-in.
- A member whose account is deleted disappears from the org without a row here. The operator's trail has it.
- Older rows aren't tagged with an org, so only the operator sees them.
- There's no email filter. Action, severity and date work as they do for the operator.

## OIDC claims

Three OIDC scopes surface org membership to your apps:

- **`org`** — a single object describing one org the user belongs to: its id, slug, role, and name.
- **`orgs`** — an array of every org the user belongs to, each with id, slug, role, and name. Request this when an app needs a tenant picker.
- **`groups`** — the user's team slugs, for apps that map group names to roles.

Which org `org` and `groups` come from is set per app by the operator, on the client's page:

- **One org** (Default until the operator selects another): both claims only ever name that org. A user who isn't a member gets no teams and no `org`. The org a user switched to in Forseti makes no difference, so a team of the same name in somebody else's org gives no rights in the app.
- **All orgs**: `groups` holds `org-slug/team-slug` for every org the user is in, and `org` follows the user's active org.

Changing the setting ends the app's existing sign-ins with Forseti, so its users sign in again. A client an owner created for their own org gets `org` for that org and can't ask for `orgs` or `groups`. The steps are in the [operator guide](../operator-guide.md#organization-for-the-groups-and-org-claims).

All three also appear at the `userinfo` endpoint. Apps that don't request any of these scopes get nothing extra, so plain `openid email` logins are unaffected. The full app-facing reference — including `organization_id` and example tokens — is in the [integration guide's scope reference](../integration-guide.md#scope-reference).

**A membership claim is not identity proof.** A user can be in the Default home org without a verified email, and on the Kratos build a member who changes their address stays a member while the new one is unverified, so relying apps must never treat an `org` claim (least of all `org.id = "default"`) as evidence of who the user is, and must never authorize on `email` without checking `email_verified`. See the [integration guide](../integration-guide.md#membership-and-verification-are-not-the-same).

## Enterprise SSO

Organizations are also the tenancy unit for commercial **SAML SSO**: each org can carry one operator-managed SAML connection, giving its members a `/sso/{org-slug}` login URL against your corporate IdP. Org owners see a read-only "Enterprise SSO" status line on their org's overview page; the operator manages connections. See [Enterprise SAML SSO](./saml.md).

## Configuration

The optional `[orgs]` table tunes cookie/invite timeouts, the landing-page and logo rate limits, the domain-verification methods, and the per-org domain ceiling (every key has a default, so the table can be omitted). The two you'll reach for most:

```toml
[orgs]
active_org_cookie_ttl_seconds = 2592000   # 30 days — how long the active-org selection is remembered per browser
invite_ttl_days = 7                        # how long a minted invite stays redeemable
```

The full key list (rate limits, domain-verification toggles, `domain_max_per_org`, and the rest) is in the [operator guide's `[orgs]` reference](../operator-guide.md#orgs-configuration).

The maximum number of orgs (`max_orgs`) is **not** a config knob — it comes from the license blob. There are no org-specific CLI commands: invites simply expire in place, and deleting an identity automatically removes all of its memberships and the pending invites it sent.

## Related

- [Commercial features](./index.md) — licensing model and the free/paid boundary.
- [Enterprise SAML SSO](./saml.md) — per-org SSO against a corporate IdP.
- [Integration guide](../integration-guide.md#scope-reference) — consuming `org` / `orgs` claims in your apps.
- [Organizations internals](https://github.com/franzos/forseti/blob/master/docs/dev/organizations-internals.md) — contributor reference (data model, gate call sites).
