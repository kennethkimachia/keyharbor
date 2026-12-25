# Security policy

KeyHarbor has **not been independently audited**. The
[threat model](docs/THREAT_MODEL.md) describes what it does and does not protect
against.

## Reporting a problem

Please report security problems privately, through
**Security > Report a vulnerability** on this repository's GitHub page. Do not
open a public issue.

Never send real secrets, keys, passphrases or vault files, even encrypted ones.
Describe the problem with fake values such as `FAKE_paystack_key_123`.

This is a personal project, so there is no guaranteed response time. Only the
latest version gets fixes.

## If you think your own secrets leaked

1. Replace the affected secrets at the services they belong to. This is the only
   step that really helps, because old Git history cannot be taken back.
2. Make sure the vault repository is private, and check who has access to it.
3. Run `keyharbor doctor` and compare the listed keys with your own devices.
