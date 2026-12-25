# KeyHarbor

[![CI](https://github.com/kennethkimachia/keyharbor/actions/workflows/ci.yml/badge.svg)](https://github.com/kennethkimachia/keyharbor/actions/workflows/ci.yml)

A command-line tool that keeps environment variables for many projects
encrypted on your machine, and synced through a private Git repository.

> **Not independently audited.** KeyHarbor uses [age](https://github.com/FiloSottile/age)
> for all encryption, but no outside expert has reviewed how it is used here.
> Read the [threat model](docs/THREAT_MODEL.md) before you rely on it.

## The problem

I moved from Windows to Ubuntu and lost my `.env.local` files. Hosting platforms
such as Vercel and Cloudflare do not show secret values again once they are
saved, so there was nowhere to copy them back from.

KeyHarbor makes an encrypted vault the source of truth. If the laptop is gone,
the Git repository and one sheet of paper are enough to get everything back.

## Demo

All values here are fake. Run it yourself with `./demo/demo.sh`, which works in a
temporary directory and ends with a full restore.

```console
$ keyharbor import demo/variables.txt -p demo-shop -e development --create
Passphrase:
Saved to demo-shop, development: 4 added.

$ keyharbor show demo-shop
Passphrase:
demo-shop
Updated:  2026-12-25
Services: paystack
Deployed: vercel, https://demo-shop.example, live

development
  NAME                   VALUE      SERVICE   CREATED      ROTATED   DASHBOARD
  CLERK_SECRET_KEY       ********   -         2026-12-25   -         -
  DATABASE_URL           ********   -         2026-12-25   -         -
  NEXT_PUBLIC_SITE_URL   ********   -         2026-12-25   -         -
  PAYSTACK_SECRET_KEY    ********   -         2026-12-25   -         -

$ keyharbor run -p demo-shop -e development -- npm run dev
```

This is all the Git host sees:

```text
     40  keyharbor.json
  11408  manifest.age
   7312  projects/3660b4a5c74388ace4eae60ae8c9fc72.age
```

## Install

You need Git 2.34 or newer, and [Go](https://go.dev/dl/) 1.27 or newer to build.

```sh
go install github.com/kennethkimachia/keyharbor/cmd/keyharbor@latest
```

Or from a copy of this repository:

```sh
go build -o keyharbor ./cmd/keyharbor
```

| System  | State |
| ------- | ----- |
| Linux   | Supported. The full test suite runs here, including tests on a real terminal. |
| macOS   | Should work. CI runs every test except the terminal ones. |
| Windows | Compiles, but is not tested yet. File permissions cannot be checked there. |

## Quick start

1. Create an **empty, private** repository for the vault. Keep it separate from
   your code.

   ```sh
   gh repo create keyharbor-vault --private
   ```

2. Create the vault. KeyHarbor shows a recovery key and a check code **once**.
   Write both down somewhere that survives losing this machine.

   ```sh
   keyharbor init --remote https://github.com/<you>/keyharbor-vault.git
   ```

3. Add variables, then use them.

   ```sh
   keyharbor import .env.local --project my-app --env development
   keyharbor set PAYSTACK_SECRET_KEY --project my-app --env production
   keyharbor run --project my-app --env development -- npm run dev
   ```

4. On a new machine, bring everything back.

   ```sh
   keyharbor restore --remote https://github.com/<you>/keyharbor-vault.git
   ```

## Commands

| Command | What it does |
| --- | --- |
| `init` | Create a vault in an empty private repository |
| `restore` | Set up this machine from the recovery key and check code |
| `import <file>` | Add a `.env` file to a project and environment |
| `set <NAME>` | Add or update one value through a hidden prompt, or `--stdin` |
| `unset <NAME>` | Remove one variable |
| `project <name>` | Edit notes, services and deployments |
| `list` | List projects; filter with `--service` and `--platform` |
| `show <project>` | Show a project; values stay hidden without `--reveal` |
| `run -- <command>` | Run a command with a project's variables |
| `export` | Write a plain-text `.env` file, after a warning |
| `sync` | Get the newest vault and show which variables changed |
| `doctor` | Check permissions, trusted keys, Git state and repository visibility |

## How it works

```mermaid
flowchart LR
  subgraph machine["Your machine"]
    cli["keyharbor"]
    key["Device key<br/>encrypted with your passphrase"]
    pins["Pinned state<br/>trusted keys, last version seen"]
    clone["Local clone<br/>encrypted files only"]
    app["Your program"]
  end
  paper["Recovery sheet<br/>kept offline"]
  host["Private Git repository<br/>not trusted"]

  key --> cli
  pins --> cli
  cli <--> clone
  clone <-->|"encrypted"| host
  cli -->|"run: variables in memory"| app
  paper -.->|"restore only"| cli
```

- Each project is one encrypted file with a random name. An encrypted manifest
  lists the keys that can open the vault and the exact hash of every project file.
- Files are encrypted to every device's key plus the recovery key. Any one of them
  opens the vault.
- Each device remembers which keys it trusts and the last version it saw,
  outside the vault. If the vault disagrees, KeyHarbor stops and asks.
- A change is saved only when the remote accepts it. KeyHarbor never
  force-pushes, and two devices cannot silently overwrite each other.

## Security summary

- **Encryption:** age with post-quantum hybrid keys (ML-KEM-768 with X25519).
  There is no custom cryptography.
- **The remote is not trusted.** Forged, swapped, deleted or outdated files are
  detected and refused. So is a new key that you did not approve.
- **Secrets stay out of the way.** They are never accepted as command arguments,
  never printed without `--reveal`, and never written to disk in plain text
  except by `export`.
- **Tests look for leaks.** One runs every command with known fake secrets, then
  searches all output, local files and Git objects for them.

[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) has the details, and
[docs/DECISIONS.md](docs/DECISIONS.md) explains the choices behind them.

## Limitations

- **Malware on an unlocked machine can read everything.** No tool of this kind
  can prevent that.
- **Git history is permanent.** Someone who gets hold of an old key can read
  every version it could open. Replace the secrets themselves if a key leaks.
- **Losing both** the device key (or its passphrase) **and the recovery sheet**
  means losing the vault. There is no back door.
- The Git host can see how many projects you have, roughly how big they are, and
  when they change.
- Saving needs a connection. Reading and `run` work offline.
- The passphrase is asked for on every use, and each check takes about a second
  and 256 MB of memory.
- `run` passes variables in the environment, which other programs you run can read.

## Roadmap

1. **Done:** local vault, sync, restore and `doctor`.
2. Add and revoke devices. Revoking will warn that old Git history stays readable
   with the old key, so the secrets themselves need replacing.
3. Send variables to Vercel and Cloudflare through their official tools, using
   standard input.
4. Reminders to replace old secrets.
5. A web dashboard that decrypts in the browser.

## Development

```sh
go test ./...          # everything, using temporary directories only
go test -race ./...
./scripts/scan.sh      # search the whole Git history for secrets
```

Tests never touch your real vault or configuration. Please use obviously fake
values, such as `FAKE_paystack_key_123`, in tests and bug reports.

## License

[MIT](LICENSE)
