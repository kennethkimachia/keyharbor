# Threat model

This describes what KeyHarbor tries to protect, from whom, and where it stops.
It has not been independently audited.

## What is being protected

1. **Secret values**, above all.
2. **Context:** project names, notes, services, links, variable names, device names
   and public keys.
3. **Integrity:** a program should never receive a value that someone else planted.

## Who is trusted

| Part | Trusted? |
| --- | --- |
| Your machine while you use it | Yes. KeyHarbor cannot protect a machine that is already compromised. |
| Your passphrase and recovery sheet | Yes. Whoever has them, plus the matching files, has the vault. |
| Every device key in the vault | Yes. Each one can read and change everything. |
| The Git host and anyone with access to the repository | **No.** |
| The network | **No.** |

## What it protects against

| Attack | Defence |
| --- | --- |
| The Git host, or someone who breaks into it, reads the vault | Everything except a 40-byte format marker is encrypted with age |
| Someone records the vault now to decrypt it with a future quantum computer | Post-quantum hybrid keys; older key types are refused |
| Someone with repository access adds their own key to the vault | The key list is encrypted and carries the vault token. A change is refused, or needs your approval by fingerprint |
| Someone forges a file, even knowing your public keys | Every file must contain the vault token, a random secret that exists only inside encrypted files |
| Someone swaps, copies, deletes or restores an old version of one file | The manifest lists the SHA-256 of every project file |
| Someone puts back an old version of the whole vault | Each device remembers the last commit and revision it accepted, and refuses to go back |
| Someone replaces the vault before you restore | `restore` compares a check code from your recovery sheet |
| Two devices save at once | The remote refuses the second push. KeyHarbor never forces |
| The vault repository is public by mistake | KeyHarbor tries to read it without credentials, and refuses to use it if that works |
| A stolen laptop | The key file is protected by your passphrase through scrypt. Use disk encryption as well |
| A tampered vault runs code through `run` | Variables such as `LD_PRELOAD`, `PATH` and `NODE_OPTIONS` are refused unless you allow each one |
| Hostile repository content, such as symlinks, hooks or huge files | The clone is bare, so nothing is checked out. Only expected file names and sizes are accepted |
| Secrets in shell history, logs, errors, crashes or commit messages | Values are never arguments. The type that holds them refuses to print. Crash output leaves out the panic value |
| Plain-text files committed by accident | `export` refuses a path that Git would track |

## What it does not protect against

- **Malware or another person on an unlocked device.** They can record your
  passphrase, read memory, or run KeyHarbor themselves.
- **An administrator (root) on your machine.**
- **Programs you start with `run`.** The variables are in their environment. On
  most systems, other programs running as you can read that environment, and the
  program may log it or pass it on.
- **Secrets that reach the disk through swap or hibernation.** Go cannot guarantee
  that memory is wiped, and KeyHarbor does not claim to. Encrypt your disk,
  including swap.
- **A weak passphrase.** Someone with your key file can guess offline. scrypt
  makes each guess slow, not impossible.
- **A stolen recovery sheet.** With access to the repository, it opens everything.
- **Someone who can already open the vault.** They know the token, so they can
  write files that pass every check. age does not prove who wrote a file.
- **Old versions.** Removing a device does not take back what it downloaded, and
  old Git history stays readable with old keys. Replace the secrets themselves.
- **An old vault offered to a brand-new machine.** A fresh restore has nothing to
  compare with, so it cannot tell that a genuine vault is out of date. Check that
  the restored variables look current.
- **Deletion.** The Git host can delete the repository. Any device with a clone
  still has a copy it can read.
- **Metadata.** The Git host sees how many projects there are, their sizes rounded
  up to 4 KB, when each one changes, and your network address.
- **Names in shell history.** Project, service and variable names, and links, are
  typed as arguments. Only values are kept out.
- **What your terminal or clipboard keeps.** The recovery sheet uses a separate
  screen without scrollback, but some terminals, recorders and clipboard managers
  keep copies anyway.
- **Attacks on the tools themselves,** such as a malicious Go module, compiler, Git
  or SSH program.

## Signed commits

age protects content but says nothing about authorship. The vault token shows that
a file was written by *some* key holder, not which one.

`keyharbor sync --signing-key ~/.ssh/id_ed25519` adds that. The device signs its
commits with SSH, and from then on refuses commits that are not signed by a key it
trusts. To accept a second device's commits, copy its `.pub` file over and run
`keyharbor sync --trust-signer <file>`.

This helps if someone steals a device key but not the SSH key. It does not help if
they have both, and a fresh restore still cannot detect an old vault.

## Known gaps

- The check for a public repository works for `https` addresses, and for SSH
  addresses on GitHub, GitLab, Bitbucket and Codeberg. For anything else,
  KeyHarbor warns that it could not tell.
- The list of variables that `run` refuses covers common programs. It cannot be
  complete.
- On Windows, KeyHarbor cannot check who can read its files.
