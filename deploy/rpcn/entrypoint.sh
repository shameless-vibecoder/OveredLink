#!/bin/sh
# First-run setup for the patched RPCN container, then exec the server.
#
#   init   create any missing config and key material in /rpcn, then exit
#   serve  do the same, then run rpcn (default)
#
# Existing files in the volume are kept: edit them there to change a running server.
# Environment variables only seed the first run. The one exception is EmailUrl, which
# always follows RPCN_EMAIL_URL so the mail bridge can be switched on and off from .env.
set -eu
umask 0007
cd /rpcn

mode="${1:-serve}"

if [ ! -f rpcn.cfg ]; then
    email_url=""
    if [ -n "${RPCN_EMAIL_URL:-}" ]; then
        email_url="$RPCN_EMAIL_URL"
    fi
    (
        umask 0077
        cat > rpcn.cfg <<CFG
CreateMissing=${RPCN_CREATE_MISSING:-true}
Verbosity=${RPCN_VERBOSITY:-Info}
Host=0.0.0.0
Port=31313
HostIPv6=
EmailUrl=${email_url}
SignTickets=true
SignTicketsDigest=SHA224
StatServer=true
StatServerHost=127.0.0.1
StatServerPort=31314
StatServerPath=rpcn_stats
StatServerCacheLife=2
AdminsList=${RPCN_ADMINS:-}
# Title allowlist (empty = allow every title). Defaults keep the server Armored Core V + Verdict Day only.
AllowedComIds=${RPCN_ALLOWED_COM_IDS-NPWR03050_00,NPWR04749_00}
AllowedServiceIds=${RPCN_ALLOWED_SERVICE_IDS-UP0700-BLUS30516_00,EP0700-BLES01440_00,JP0506-BLJS10150_00,UP0700-BLUS31194_00,EP0700-BLES01898_00,JP0506-BLJM61014_00,UP0700-NPUB31245_00,EP0700-NPEB01440_00,JP0506-NPJB00370_00}
CFG
    )
    echo "rpcn-entrypoint: wrote rpcn.cfg"
fi

# EmailUrl follows the environment on every start (empty = no e-mail verification).
if ! grep -qxF "EmailUrl=${RPCN_EMAIL_URL:-}" rpcn.cfg; then
    tmp="$(mktemp rpcn.cfg.XXXXXX)"
    RPCN_EMAIL_URL="${RPCN_EMAIL_URL:-}" awk 'BEGIN{done=0; v=ENVIRON["RPCN_EMAIL_URL"]} /^EmailUrl=/ {print "EmailUrl=" v; done=1; next} {print} END{if(!done) print "EmailUrl=" v}' rpcn.cfg > "$tmp"
    chmod 0600 "$tmp"
    mv "$tmp" rpcn.cfg
    echo "rpcn-entrypoint: updated EmailUrl in rpcn.cfg"
fi

if [ ! -f servers.cfg ]; then
    cat > servers.cfg <<'CFG'
# Format: communication_id|server|world|lobbies(separated by comma)
# Armored Core V (US BLUS30516 / EU BLES01440 / JP BLJS10150)
NPWR03050_00|1|65537|
NPWR03050_00|1|65538|
# Armored Core: Verdict Day (US BLUS31194 / EU BLES01898 / JP BLJM61014)
NPWR04749_00|1|65537|
NPWR04749_00|1|65538|
CFG
    echo "rpcn-entrypoint: wrote servers.cfg"
fi

if [ ! -f scoreboards.cfg ]; then
    cat > scoreboards.cfg <<'CFG'
# Syntax: communication_id|board_ids|rank_limit|update_mode|sort_mode|upload_num_limit|upload_size_limit
# Armored Core V
NPWR03050_00|1|1000|NORMAL_UPDATE|DESCENDING_ORDER|10|6000000
# Armored Core: Verdict Day (Board 1: AC5 Total, Board 2: Hardcore Mode)
NPWR04749_00|1,2|1000|NORMAL_UPDATE|DESCENDING_ORDER|10|6000000
CFG
    echo "rpcn-entrypoint: wrote scoreboards.cfg"
fi

if [ ! -f server_redirs.cfg ]; then
    : > server_redirs.cfg
fi

# Warn upgrading pre-M3 operators if existing volume configs still omit Armored Core: Verdict Day.
for cfg_file in rpcn.cfg servers.cfg scoreboards.cfg; do
    if [ -f "$cfg_file" ] && ! grep -q "NPWR04749_00" "$cfg_file"; then
        echo "rpcn-entrypoint: WARNING: existing $cfg_file does not include NPWR04749_00 (Armored Core: Verdict Day); add ACVD entries or reset defaults to enable Verdict Day matchmaking/tickets/scoreboards" >&2
    fi
done

# Ticket signing key: secp224k1, the curve real PSN tickets (and RPCN) use for SHA-224.
if [ ! -f ticket_private.pem ]; then
    ( umask 0077; openssl ecparam -name secp224k1 -genkey -noout -out ticket_private.pem )
    echo "rpcn-entrypoint: generated ticket_private.pem"
fi
if [ ! -f ticket_public.pem ]; then
    openssl ec -in ticket_private.pem -pubout -out ticket_public.pem 2>/dev/null
    chmod 0644 ticket_public.pem
    echo "rpcn-entrypoint: wrote ticket_public.pem"
fi

# TLS identity for 31313/tcp. Self-signed by default; drop a real cert.pem/key.pem
# (PKCS#8 key) into the volume to replace it.
if [ ! -f cert.pem ] || [ ! -f key.pem ]; then
    rpcn --cert-gen >/dev/null
    chmod 0600 key.pem
    echo "rpcn-entrypoint: generated self-signed cert.pem/key.pem"
fi

mkdir -p db
chmod 2770 db 2>/dev/null || true

# World Mode only needs the public half of the ticket key; it gets its own volume so the
# internet-facing overedlink container never sees the private keys or rpcn.cfg.
if [ -d /rpcn-pub ] && [ -w /rpcn-pub ]; then
    cp -f ticket_public.pem /rpcn-pub/ticket_public.pem
    chmod 0644 /rpcn-pub/ticket_public.pem
fi

if [ "$mode" = "init" ]; then
    echo "rpcn-entrypoint: init complete"
    exit 0
fi
exec rpcn
