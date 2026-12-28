# Security

Report a vulnerability privately with [this form](https://github.com/X-Solutions-vn/visitorprint/security/advisories/new) (a GitHub account is needed), not in a
public issue. Say which version or commit it is, how to reproduce it and what an attacker gains. Leave out real visitors' data and your own secrets.

Fixes go into the newest release and `main`; older releases get none.

Not vulnerabilities, because they are how it works: a visitor can forge the signals its browser sends, and a visit matched only by similarity has
`verified: false`. What that means for a login or a payment is in the [README](README.md#how-a-visitor-is-identified) and in
[docs/limits.md](docs/limits.md).
