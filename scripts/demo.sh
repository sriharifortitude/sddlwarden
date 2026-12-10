#!/usr/bin/env bash
# Prints the README's example: each command, then what it prints. Run from anywhere, after
# dotnet build -c Release.
set -u
cd "$(dirname "$0")/.."
bin=${SDDLWARDEN:-"dotnet src/SddlWarden/bin/Release/net10.0/sddlwarden.dll"}
run() {
  echo "\$ sddlwarden $*"
  $bin "$@" 2>&1 | tr -d '\r'
}
run -f testdata/folders.txt
echo
run --type service -f testdata/services.txt
echo
run --domain-sid S-1-5-21-1000-2000-3000 -f testdata/get-adobject.json
