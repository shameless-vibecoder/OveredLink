#!/usr/bin/env bash
# Pull OveredLink snapshot archives from a server to an off-host folder and verify them.
#
#   pull-snapshots.sh <ssh-target> <dest-dir> [remote-dir]
#
# remote-dir defaults to /var/lib/overedv/backups/auto. For the container stack it is the
# backups/auto folder inside the overedlink data volume, e.g.
#   /var/lib/docker/volumes/<project>_overedlink_data/_data/backups/auto
#
# Environment:
#   OVEREDLINK_SSH_OPTS   extra ssh options, e.g. "-i /path/to/key"
#   OVEREDLINK_BIN        overedlink binary used for "admin backup verify" (default: overedlink in PATH)
#   OVEREDLINK_REMOTE_SUDO=0   set when the ssh user can read the snapshot folder without sudo
#
# Archives are only ever added: nothing is deleted locally, so a server-side prune or a
# compromised server cannot remove off-host history. Every archive is verified once (the
# names are remembered in <dest-dir>/.verified); one that fails is renamed *.corrupt and
# the script exits non-zero. A failed or partial transfer also exits non-zero, after
# verifying whatever did arrive.
set -uo pipefail

if [ $# -lt 2 ]; then
    echo "usage: $0 <ssh-target> <dest-dir> [remote-dir]" >&2
    exit 2
fi
TARGET="$1"
DEST="$2"
REMOTE="${3:-/var/lib/overedv/backups/auto}"
BIN="${OVEREDLINK_BIN:-overedlink}"
RSYNC_PATH="sudo rsync"
[ "${OVEREDLINK_REMOTE_SUDO:-1}" = "0" ] && RSYNC_PATH="rsync"

if ! command -v "$BIN" >/dev/null 2>&1; then
    echo "error: verifier '$BIN' not found (set OVEREDLINK_BIN)" >&2
    exit 2
fi
if [ ! -d "$DEST" ]; then
    mkdir -p "$DEST" || exit 2
    chmod 700 "$DEST"
fi
DONE="$DEST/.verified"
touch "$DONE" || exit 2

rsync -a --ignore-existing --chmod=F600 \
    --include='overedlink-*.tar.gz' --exclude='*' \
    -e "ssh -o BatchMode=yes -o ConnectTimeout=20 ${OVEREDLINK_SSH_OPTS:-}" \
    --rsync-path="$RSYNC_PATH" \
    "$TARGET:$REMOTE/" "$DEST/"
rsync_rc=$?
if [ "$rsync_rc" -ne 0 ]; then
    echo "warning: rsync exited with status $rsync_rc; verifying what arrived" >&2
fi

fail=0
new=0
total=0
for f in "$DEST"/overedlink-*.tar.gz; do
    [ -f "$f" ] || continue
    name="${f##*/}"
    if grep -qxF "$name" "$DONE"; then
        total=$((total + 1))
        continue
    fi
    new=$((new + 1))
    if "$BIN" admin backup verify "$f" >/dev/null 2>&1; then
        echo "ok      $name"
        printf '%s\n' "$name" >> "$DONE"
        total=$((total + 1))
    else
        echo "CORRUPT $name" >&2
        mv -f "$f" "$f.corrupt"
        fail=1
    fi
done

echo "checked $new new archive(s); $total verified in $DEST"
[ "$rsync_rc" -ne 0 ] && fail=1
exit "$fail"
