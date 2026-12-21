# Reporting a security issue

This is a self-hosted project with one maintainer. It is not run as a managed
service, but a deployment can hold other people's inventory data, so reports are
welcome and will be taken seriously.

**Please do not open a public issue for a security problem.** Report the
vulnerability privately through a GitHub security advisory:

<https://github.com/crow50/DOOM/security/advisories/new>

Or contact the maintainer directly. You should get a first reply within 14
days. There is one maintainer, so no date is promised for a fix.

Useful things to include: what you did, what happened, what you expected, and
which version or commit you were on. A proof of concept helps but is not
required.

## Scope

In scope: anything in this repository - the application, the container
configuration, the reverse proxy configuration, the database role setup.

Out of scope, because they are documented non-goals rather than oversights
(see [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) §6):

- A malicious operator or host root
- Data at rest on a stolen disk - full-disk encryption is the operator's job
- Username disclosure on the registration form - accepted, reasoned in
  [docs/DECISIONS.md](docs/DECISIONS.md) D-05
- NFC tag cloning - physically unpreventable with cheap NDEF tags, handled by
  making the tag's URL a low-value capability
- Denial of service at network scale

## What already exists

Before reporting, it may be worth checking
[docs/SECURITY.md](docs/SECURITY.md), which maps each implemented control to
the threat it answers, and its §4 listing known accepted risks.

Current review: [release security assessment](docs/security/RELEASE-ASSESSMENT.md),
[ASVS status](docs/security/SUMMARY.md), and [hosted readiness](docs/security/HOSTED-READINESS.md).
No ASVS level or release readiness is implied by scanner success.
