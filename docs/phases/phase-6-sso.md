# Phase 6: SSO and enterprise identity

> **Release:** v3.4+ · **Size:** L · **Depends on:** [Phase 5](phase-5-lifecycle-admin.md) · **Progress:** 0 · [← Overview](README.md)

**Goal:** teams with an identity provider (IdP) manage access through it. **The IdP controls who can reach the relay and who should be a member. It never holds or derives vault keys.** An IdP or relay compromise must not expose secrets.

## Design

### What SSO does

- **Relay and console login:** `sinduk login --sso` runs the OIDC device-code or browser flow (SAML via the relay's web endpoint) and returns a short-lived relay token. This replaces hand-issued long-lived tokens for SSO teams.
- **Identity binding:** at first login, the relay records `idp_subject ↔ sinduk_id` (signing-key fingerprint). Admins see a verified email next to the safety code during onboarding, which makes the out-of-band key check easier.
- **Group → access mapping:** IdP groups (e.g. `eng-platform`) map to org roles and relay ACLs, and can *suggest* vault membership as [requests](phase-5-lifecycle-admin.md#request-then-sign). Joining still needs an admin-signed `add_member`.
- **Deprovisioning:** when a user is disabled in the IdP (SCIM or webhook), the relay revokes their tokens right away and starts offboarding.

### What SSO must not do

- Hold, escrow, or derive vault keys or master passwords. An SSO login alone never decrypts anything.
- Become the authority on vault roles. Those come from the [signed membership log](phase-2-signed-protocol.md#membership-log-signed-hash-chained); the IdP only drives requests.

### Hooks already in place

So SSO needs no format break:

- The optional `idp_binding` claim in identities and ops ([Phase 2](phase-2-signed-protocol.md#identity-signing-keys-not-random-uuids)).
- Pluggable relay auth and principal-based ACLs and audit ([Phase 3](phase-3-transports.md#relay-v2)).
- Machine identities kept separate from people ([Phase 4](phase-4-environments.md#machine-identities-for-ci)); CI workload identity is a natural extension.

### Order

OIDC first (simpler; covers Google, GitHub, Okta, Entra ID), then SAML through the same auth layer. (Open question 7.)

## Deliverables

- [ ] OIDC login to the relay and console (device-code and browser flows), short-lived relay tokens.
- [ ] SAML through the same auth layer.
- [ ] `idp_subject ↔ sinduk_id` binding; verified email shown next to the safety code.
- [ ] IdP group → org role and relay ACL mapping; group-suggested vault requests.
- [ ] Deprovisioning via SCIM or IdP webhook.
- [ ] CI workload identity (e.g. GitHub Actions OIDC) for machine identities.

## Exit criteria

- A user disabled in the IdP loses relay access within minutes, and a vault admin is prompted to sign `remove_member` + rotation.
- Docs state clearly that disabling a user can't take back secrets already synced to their device.
