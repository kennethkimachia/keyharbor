#!/usr/bin/env bash
# Try KeyHarbor with fake data: create a vault, use it, lose the computer, and
# restore everything. Needs Go and Git.
#
# Everything happens in a temporary directory that is deleted at the end. Your
# own KeyHarbor files are not touched. Use throwaway passphrases.
set -euo pipefail

cd "$(dirname "$0")/.."
sandbox="$(mktemp -d)"
trap 'rm -rf "$sandbox"' EXIT

export KEYHARBOR_HOME="$sandbox/laptop/keyharbor"
remote="$sandbox/vault.git"
git init --quiet --bare --initial-branch=main "$remote"
go build -o "$sandbox/keyharbor" ./cmd/keyharbor

say() { printf '\n# %s\n' "$*"; }
keyharbor() {
  printf '\n$ keyharbor %s\n' "$*"
  "$sandbox/keyharbor" "$@"
}

say "1. Create a vault. Save the recovery sheet, you will need it in step 4."
keyharbor init --remote "$remote" --device-name laptop

say "2. Import fake variables and look at them."
keyharbor import demo/variables.txt -p demo-shop -e development --create
keyharbor project demo-shop --platform vercel --url https://demo-shop.example --status live --add-service paystack
keyharbor list
keyharbor show demo-shop

say "3. Run a command with the variables, without writing a file."
keyharbor run -p demo-shop -e development -- sh -c 'echo "The site is $NEXT_PUBLIC_SITE_URL"'

say "What the Git host can see:"
git --git-dir="$remote" ls-tree -r --long main

say "4. Lose the computer, then restore from the remote and the recovery sheet."
rm -rf "$sandbox/laptop"
export KEYHARBOR_HOME="$sandbox/new-laptop/keyharbor"
keyharbor restore --remote "$remote" --device-name new-laptop
keyharbor show demo-shop
keyharbor doctor
