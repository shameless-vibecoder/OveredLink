#!/usr/bin/env bash
# One-command OveredLink full stack: relay + World Mode + patched RPCN (+ optional mail).
#
#   scripts/full-stack.sh up [--tls] [--discord]   build and start everything
#   scripts/full-stack.sh down                     stop (data volumes are kept)
#   scripts/full-stack.sh status | logs [service] | admin <args...>
#   scripts/full-stack.sh backup                   take a verified snapshot now
#
# Needs Docker Compose v2.24+, either as "docker compose" or as the provider behind
# "podman compose" (rootless Podman is fine). Set COMPOSE="..." to force a command.
# First run creates .env from .env.full.example; edit WORLD_ADVERTISE_IP there.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [ -n "${COMPOSE:-}" ]; then
    read -r -a COMPOSE_CMD <<<"$COMPOSE"
elif command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    COMPOSE_CMD=(docker compose)
elif command -v podman >/dev/null 2>&1 && podman compose version >/dev/null 2>&1; then
    COMPOSE_CMD=(podman compose)
else
    echo "error: need 'docker compose' (v2.24+) or 'podman compose' with a Docker Compose provider" >&2
    exit 1
fi

FILES=(-f docker-compose.yml -f docker-compose.full.yml)

env_get() {
    # Last assignment of KEY in .env, without trailing CR, inline comments, or surrounding quotes.
    sed -n "s/^$1=//p" .env 2>/dev/null | tail -n 1 | tr -d '\r' | sed -e 's/[[:space:]]*#.*$//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/"
}

env_set() {
    local key="$1" val="$2" tmp
    tmp="$(mktemp .env.XXXXXX)"
    chmod 600 "$tmp"
    # The value travels through the environment, not awk -v, so backslashes stay literal.
    ENV_KEY="$key" ENV_VAL="$val" awk '
        BEGIN { k = ENVIRON["ENV_KEY"]; v = ENVIRON["ENV_VAL"]; done = 0 }
        index($0, k "=") == 1 { print k "=" v; done = 1; next }
        { print }
        END { if (!done) print k "=" v }' .env > "$tmp"
    mv "$tmp" .env
}

ensure_env() {
    if [ ! -f .env ]; then
        ( umask 077; cp .env.full.example .env )
        echo "Created .env from .env.full.example."
    fi
    chmod 600 .env
    # A .env written for the relay-only setup lacks the wiring between the services.
    # Add whatever is missing with the full-stack default; never change existing lines.
    local line key added=""
    while IFS= read -r line; do
        case "$line" in ''|'#'*) continue ;; esac
        key="${line%%=*}"
        if ! grep -q "^$key=" .env; then
            printf '%s\n' "$line" >> .env
            added="$added $key"
        fi
    done < .env.full.example
    if [ -n "$added" ]; then
        echo "Added missing settings to .env from .env.full.example:$added" >&2
    fi
    local k
    for k in WORLD_ENABLE RPCN_DB WORLD_TICKET_PUBKEY RPCN_STATS_URL RPCN_PEERS_URL; do
        if [ -z "$(env_get "$k")" ] || [ "$(env_get "$k")" = "false" ]; then
            echo "warning: $k is '$(env_get "$k")' in .env; the full stack expects the value in .env.full.example." >&2
        fi
    done
    if [ "$(env_get WORLD_ADVERTISE_IP)" = "127.0.0.1" ]; then
        echo "note: WORLD_ADVERTISE_IP is 127.0.0.1 - World Mode will only work from this machine." >&2
        echo "      Set it in .env to the address players connect to, then run 'up' again." >&2
    fi
    local bridge_url_prefix="smtp://" bridge_host="@127.0.0.1:2525"
    if [ -n "$(env_get RESEND_API_KEY)" ]; then
        if [ -z "$(env_get SMTP_PASS)" ]; then
            env_set SMTP_PASS "$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
        fi
        local u p
        u="$(env_get SMTP_USER)"
        p="$(env_get SMTP_PASS)"
        case "$u$p" in
            *[!A-Za-z0-9._-]*)
                echo "error: SMTP_USER and SMTP_PASS may only contain letters, digits, '.', '-' and '_'." >&2
                exit 1 ;;
        esac
        if [ -z "$u" ]; then echo "error: SMTP_USER is empty in .env" >&2; exit 1; fi
        env_set RPCN_EMAIL_URL "$bridge_url_prefix$u:$p$bridge_host"
    else
        # Mail switched off again: do not leave RPCN pointing at a bridge that is not running.
        case "$(env_get RPCN_EMAIL_URL)" in
            *"$bridge_host") env_set RPCN_EMAIL_URL "" ;;
        esac
    fi
}

profiles() {
    PROFILES=()
    if [ -n "$(env_get RESEND_API_KEY)" ]; then PROFILES+=(--profile mail); fi
    local a
    for a in "$@"; do
        case "$a" in
            --tls) PROFILES+=(--profile tls) ;;
            --discord) PROFILES+=(--profile discord) ;;
            *) echo "error: unknown option $a" >&2; exit 2 ;;
        esac
    done
}

compose() { "${COMPOSE_CMD[@]}" "${FILES[@]}" "$@"; }

cmd="${1:-}"
[ $# -gt 0 ] && shift
case "$cmd" in
    up)
        ensure_env
        profiles "$@"
        compose ${PROFILES[@]+"${PROFILES[@]}"} up -d --build
        echo
        echo "OveredLink full stack is starting."
        echo "  RPCN (accounts, matchmaking)  tcp 31313, udp 3657"
        echo "  Relay                         tcp+udp 36100"
        echo "  World Mode                    tcp 50017, udp 50018"
        echo "  Web portal / API              http://127.0.0.1:36101"
        echo "Check it with: $0 status"
        ;;
    down)
        compose --profile mail --profile tls --profile discord down
        ;;
    status)
        compose --profile mail --profile tls --profile discord ps
        ;;
    logs)
        compose --profile mail --profile tls --profile discord logs --tail "${TAIL:-100}" "$@"
        ;;
    admin)
        compose exec overedlink overedlink admin "$@"
        ;;
    backup)
        compose exec overedlink overedlink admin backup full
        ;;
    *)
        sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
        exit 2
        ;;
esac
