# Design decisions

The main choices, what was rejected, and what each one costs.

## Encryption

**age, with post-quantum hybrid keys only.** age 1.4 warns about its older X25519
keys, and future versions will refuse to encrypt with them. A vault sits in Git
history for years, so files recorded today must stay safe. age also refuses to mix
the two types in one file. Cost: public keys are about 2,000 characters long, so
people compare a short fingerprint.

*Rejected:* X25519 keys, for the reason above. GPG, because it is easy to misuse and
hard to script safely. Home-made combinations of ciphers, always.

**The passphrase protects only the local key file.** age does not allow a passphrase
next to other recipients. It would also have to be typed on every device and could
never be changed for one device alone.

## Trusting the vault

**A secret token inside every file.** Anyone who knows a public key can create a file
that decrypts correctly. age's author describes a simple remedy for
[self-authenticating data](https://words.filippo.io/age-authentication/): put a
secret in the file that an attacker cannot know. KeyHarbor stores a random 256-bit
token in every encrypted file and pins it on each device.

*Rejected:* a home-made signature or MAC scheme. Commit signatures as the only
defence, because they need an SSH key and do not help a fresh restore.

**An encrypted manifest that lists every file's hash.** The token alone would not stop
someone from deleting a project, or putting back an old copy of one. Cost: every
save rewrites the manifest.

**A check code on the recovery sheet.** A new machine has no pinned keys, which makes
restore the moment when a forged vault would be most dangerous. The code is a short
hash of the vault's ID and token. Cost: one more thing to write down.

**Restore removes other devices by default.** A restore usually means a machine was
lost. Keeping a device takes a deliberate answer.

## Storage

**One file per project, named with a random ID.** Names in the repository would reveal
clients and services. A single file for everything would make each change look the
same, but any two edits would conflict. Files are padded to 4 KB steps, so size
says little about the content.

**A bare clone, with no files checked out.** The remote is untrusted, and a normal
checkout would follow its symlinks and attributes. With a bare clone, KeyHarbor
builds the commit, pushes it, and only then moves its own pointer. A failed save
therefore needs no clean-up. Cost: you cannot browse the files in a folder.

**The `git` program, not a Go library.** It uses the credentials and SSH setup you
already have. It is always called with an argument list, never through a shell, and
with hooks and unusual transports turned off.

**No saving while offline.** Encrypted files cannot be merged by Git. Saving only when
the remote accepts means there is never an unpushed change to reconcile.

*Rejected:* an offline queue, because it would need a merge screen for secrets.

## Commands

**The passphrase is asked for every time.** Keeping it in memory or in the system
keychain would be easier to use, but any program running as you could then use it.
This may become an option later.

**`run` replaces KeyHarbor with your command** on Linux and macOS, instead of starting
it as a child. Signals, the terminal and the exit code then work without any
forwarding, and the decrypted vault leaves memory. Windows has no equivalent, so
there KeyHarbor waits and passes the exit code on.

**`--project` and `--env` are always required** when they matter. Guessing from the
folder name could put a production secret in the wrong place.

**`--reveal` works only on a terminal.** Otherwise a stray redirect or a script would
write secrets to a file.

**Its own `.env` parser.** Tools disagree about details such as `#` inside a value. An
existing library would silently pick one reading, and a secret could be cut short
without anyone noticing. This parser keeps the whole value and warns, and its errors
never quote the file.

**Two commands beyond the first plan.** `project` exists because nothing else could set
the platforms and notes that `list` and `show` display. `unset` exists because an
import mistake needs an undo.

## Dependencies

| Module | Why it is needed |
| --- | --- |
| `filippo.io/age` | All encryption |
| `github.com/spf13/cobra` | Commands, options and help text |
| `golang.org/x/term` | Reading a passphrase without showing it |
| `golang.org/x/sys` | File locks, turning off core dumps, detecting a multiline paste |

age already depends on the two `golang.org/x` modules. Tests use only the standard
library and these four.

*Rejected:* Go's `runtime/secret` package, which erases some memory. It is still
experimental, covers only some systems, and could suggest a guarantee that
KeyHarbor cannot give.
