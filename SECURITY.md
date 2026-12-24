# Security policy

## Reporting a vulnerability

Please report it privately with GitHub's **[Report a vulnerability](https://github.com/imShakil/sinduk/security/advisories/new)**
form, not in a public issue. Include the version, what an attacker can do, and steps to reproduce it. Never include real
secrets or tokens.

You can expect a first reply within 7 days. Once a fix is released, the advisory is published and credits you, unless you
prefer otherwise.

## Supported versions

| Version | Security fixes |
|---|---|
| 3.x (beta) | Yes |
| 2.1.0 and older | No. Their relay operator could decrypt synced vaults; please upgrade. |

## What sinduk protects, and what it does not

The [threat model](docs/phases/README.md#threat-model) lists what each kind of attacker must not be able to do. In short:

- The relay, shared folders and S3 buckets are treated as hostile storage: they cannot read secrets, forge changes or
  change who is a member.
- They can see vault names, sizes, timing and who synced, and they can withhold updates.
- Someone removed from a vault keeps what they already saw. Change those secrets at their source.
- Malware running as you, while sinduk is unlocked, can read what you can read.

**The cryptographic design has not been reviewed by an independent party yet.** That review is planned before 3.0.0.
