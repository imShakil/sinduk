# Phase 6: SSO and enterprise identity

> **Release:** v3.4+ · **Size:** L · **Depends on:** [Phase 5](phase-5-lifecycle-admin.md) · **Progress:** built, except groups and SCIM ([#250](https://github.com/imShakil/sinduk/issues/250)) · [← Overview](README.md)

**Goal:** teams with an identity provider (IdP) manage access through it. **The IdP controls who can reach the relay and who should be a member. It never holds or derives vault keys.** An IdP or relay compromise must not expose secrets.

## Design

### What SSO does

- **Relay and console login:** `sinduk login --sso` runs the OIDC device-code or browser flow and returns a short-lived relay token. This replaces hand-issued long-lived tokens for SSO teams.
- **Identity binding:** at first login, the relay records `idp_subject ↔ sinduk_id` (signing-key fingerprint). Admins see a verified email next to the safety code during onboarding, which makes the out-of-band key check easier.
- **Group → access mapping:** IdP groups (e.g. `eng-platform`) map to org roles and relay ACLs, and can *suggest* vault membership as [requests](phase-5-lifecycle-admin.md#request-then-sign). Joining still needs an admin-signed `add_member`.
- **Deprovisioning:** when a user is disabled in the IdP (SCIM or webhook), the relay revokes their tokens right away and starts offboarding.

### What SSO must not do

- Hold, escrow, or derive vault keys or master passwords. An SSO login alone never decrypts anything.
- Become the authority on vault roles. Those come from the [signed membership log](phase-2-signed-protocol.md#membership-log-signed-hash-chained); the IdP only drives requests.

### Hooks already in place

So SSO needs no format break:

- The optional `idp_binding` claim in identities and ops ([Phase 2](phase-2-signed-protocol.md#identity-signing-keys-not-random-uuids)).
- Pluggable relay auth and principal-based ACLs and audit (Phase 3).
- Machine identities kept separate from people (Phase 4); CI workload identity is a natural extension.

### Order

OIDC only: it covers Google, Okta and Entra ID. SAML is not planned ([#119](https://github.com/imShakil/sinduk/issues/119)): every such provider also offers OIDC, and SAML's XML signatures are a common source of login bypasses.

## Deliverables

- [x] OIDC login to the relay and console (device-code and browser flows), short-lived relay tokens.
- [x] `idp_subject ↔ sinduk_id` binding; account email shown next to the safety code, as a hint only: whoever opens an invite link first has their key on that account.
- [x] SSO accounts get session-length relay access, also from `sinduk join`.
- [ ] IdP group → org role and relay ACL mapping; group-suggested vault requests. When a team asks: #250.
- [ ] Deprovisioning via SCIM or IdP webhook. When a team asks: #250.
- [x] CI workload identity: GitHub Actions signs in to the relay without a stored token. The machine's decryption key stays a GitHub secret, as the relay must never hold it.

## Exit criteria

- A user disabled in the IdP loses SSO access when their session runs out (8 hours by default). An admin offboards them to end it at once, which prompts vault admins to sign `remove_member` + rotation. Within minutes and without an admin: #250.
- Docs state clearly that disabling a user can't take back secrets already synced to their device.
