#!/usr/bin/env bash
# Deploy goc2 on imrnes. Runs as root, invoked ONLY through
# /usr/local/bin/gh-actions-goc2 (forced command).
#
# The host never builds: CI uploads the goc2-payload artifact for the commit and
# this script pulls it by artifact id, verifies the digest, installs the
# binaries and restarts the unit.
set -euo pipefail

APP=/opt/goc2
UNIT=goc2
REPO=IMRNES/goc2
ARTIFACT=goc2-payload
HEALTH=http://127.0.0.1:18400/healthz

say() { printf '%s\n' "$*"; }
die() { printf 'FATAL: %s\n' "$*" >&2; exit 1; }

sha=${1:-}
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || die "usage: deploy.sh <40-char commit sha>"

command -v gh >/dev/null 2>&1 || die "gh is required on the host"
[ -f "$APP/.env" ] || die "no $APP/.env"

# The deploy script travels with the commit. Re-exec when the checked-in copy
# differs so a fix to this script takes effect with the release that carries it.
self=$(mktemp)
if gh api "repos/$REPO/contents/deploy/deploy.sh?ref=$sha" -H "Accept: application/vnd.github.raw" > "$self" 2>/dev/null; then
  if ! cmp -s "$self" "$0"; then
    say "deploy.sh at $sha differs; updating"
    chmod 0755 "$self"
    mv "$self" "$0"
    exec "$0" "$sha"
  fi
  rm -f "$self"
else
  rm -f "$self"
  say "warning: could not fetch deploy.sh at $sha; continuing with the installed one"
fi

say "── resolve artifact ──"
run_id=$(gh api "repos/$REPO/actions/runs?head_sha=$sha&per_page=20" \
  --jq '.workflow_runs[] | select(.name == "Build & Deploy") | "\(.id) \(.head_branch)"' 2>/dev/null \
  | awk '$2 == "main" { print $1; exit }' || true)
[ -n "$run_id" ] || die "no Build & Deploy run for $sha on main"
say "run    : $run_id"

art_id=$(gh api "repos/$REPO/actions/runs/$run_id/artifacts" \
  --jq ".artifacts[] | select(.name == \"$ARTIFACT\") | .id" 2>/dev/null | head -1 || true)
[ -n "$art_id" ] || die "run $run_id has no $ARTIFACT artifact"
say "artifact: $art_id"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
gh api "repos/$REPO/actions/artifacts/$art_id/zip" > "$tmp/art.zip" \
  || die "cannot download $ARTIFACT from run $run_id"
unzip -qo "$tmp/art.zip" -d "$tmp/x" || die "cannot unpack the artifact zip"

expected=$(tr -d '[:space:]' < "$tmp/x/goc2-payload.sha256")
actual=$(sha256sum "$tmp/x/goc2-payload.tar.gz" | cut -d' ' -f1)
[ "$actual" = "$expected" ] || die "digest mismatch: got $actual want $expected"

mkdir -p "$tmp/payload"
tar -C "$tmp/payload" -xzf "$tmp/x/goc2-payload.tar.gz"
for bin in goc2-server; do
  [ -x "$tmp/payload/bin/$bin" ] || die "payload is missing bin/$bin"
done
for b in beacon-linux-amd64 beacon-linux-arm64 beacon-windows-amd64.exe beacon-windows-386.exe beacon-darwin-amd64 beacon-darwin-arm64; do
  [ -f "$tmp/payload/beacon/$b" ] || die "payload is missing beacon/$b"
done

say "── install ──"
install -d -m 0755 -o goc2 -g goc2 "$APP/bin" "$APP/beacon"
install -m 0755 -o goc2 -g goc2 "$tmp/payload/bin/goc2-server" "$APP/bin/goc2-server.new"
mv -f "$APP/bin/goc2-server.new" "$APP/bin/goc2-server"
for f in "$tmp/payload/beacon/"*; do
  install -m 0755 -o goc2 -g goc2 "$f" "$APP/beacon/$(basename "$f").new"
  mv -f "$APP/beacon/$(basename "$f").new" "$APP/beacon/$(basename "$f")"
done

if ! cmp -s "$tmp/payload/goc2.service" "/etc/systemd/system/$UNIT.service"; then
  install -m 0644 "$tmp/payload/goc2.service" "/etc/systemd/system/$UNIT.service"
  systemctl daemon-reload
  say "unit updated"
fi

# The port may still be held by whatever ran on it before (a previous listener,
# an adapter). Stop the unit and any process bound to the operator port, then
# start fresh: a failed bind inside systemd's restart loop hides the real cause
# behind "did not become healthy".
say "── restart ──"
systemctl stop "$UNIT" 2>/dev/null || true
fuser -k 18400/tcp 2>/dev/null || true
sleep 1
systemctl reset-failed "$UNIT" 2>/dev/null || true
systemctl start "$UNIT"
for _ in $(seq 1 30); do
  if curl -fsS --max-time 3 "$HEALTH" >/dev/null 2>&1; then
    say "deployed $sha (health ok)"
    exit 0
  fi
  sleep 1
done
systemctl --no-pager -l status "$UNIT" | head -20 || true
die "goc2 did not become healthy after restart"
