# Optional Discord status publisher

Python 3.10+ standard library only. Create a webhook in your Discord channel's
Integrations settings, then configure it as an environment variable:

```sh
export OVEREDV_API=http://127.0.0.1:36101
export DISCORD_WEBHOOK_URL='https://discord.com/api/webhooks/WEBHOOK_ID/WEBHOOK_TOKEN'
export DISCORD_STATE_FILE=/tmp/overedv-discord-message
python3 bot.py
```

The process polls stats/map once per minute, posts once and edits that message.
The optional state file stores only the numeric message ID across restarts.
Set `DISCORD_MESSAGE_ID` to edit a previously created webhook message. Configure
`POLL_SECONDS` (minimum 30). Rate-limit responses delay retries. No user IPs or
player names are posted. Mentions are disabled. Protect webhook URLs as secrets;
never commit `.env`. Only enabling this component sends telemetry to Discord.

Compose: set `DISCORD_WEBHOOK_URL` in `server/.env`, then run
`docker compose --profile discord up -d`. Stop/remove this service to disable it.

For a Gateway bot with slash commands, `discord.py` is an optional third-party
alternative; it is deliberately not required or bundled. This publisher updates
webhook-owned messages and does not implement Gateway authentication or commands.
