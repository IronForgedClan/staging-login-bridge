# staging-login-bridge

A Cloudflare Worker that wraps Discord OAuth2 in OpenID Connect, so Cloudflare Access (Zero Trust team `ironforged-clan`) can offer "Login with Discord" on the Iron Forged staging gate. Access policies match the Discord user `id` claim.

Live at `https://login-bridge.ironforged.dev` (Worker `discord-oidc`, Ironforged Clan account).

## Credit

Based on [Erisa/discord-oidc-worker](https://github.com/Erisa/discord-oidc-worker) by Erisa A, MIT licensed (see `LICENSE`). Changes: config via Worker vars and secrets instead of `config.json`; the guild list, role claims and bot token are removed; only `/authorize/email`, `/token` and `/jwks.json` remain.

## Configuration

| Name | Kind | Value |
|---|---|---|
| `DISCORD_CLIENT_ID` | var (`wrangler.jsonc`) | Discord application id |
| `REDIRECT_URL` | var (`wrangler.jsonc`) | `https://ironforged-clan.cloudflareaccess.com/cdn-cgi/access/callback`, also added to the Discord application's redirects |
| `DISCORD_CLIENT_SECRET` | Worker secret | Discord OAuth2 client secret. Source of truth: Doppler project `staging-login-bridge`, config `prd`; pushed with `npm run secrets:doppler` |
| `DISCORD_ALLOWED_USERS` | Worker secret | Who may log in: `{[discordId,label],[discordId,label]}`. Only ids count; unset or empty lets nobody in. Same Doppler source |
| `KV` | KV namespace `staging-login-bridge-keys` | RSA signing key pair, generated on first use |

## Access settings

Zero Trust > Settings > Authentication > Add new > OpenID Connect:

- App ID: the Discord application id
- Client secret: the same Discord client secret
- Auth URL: `https://login-bridge.ironforged.dev/authorize/email`
- Token URL: `https://login-bridge.ironforged.dev/token`
- Certificate URL: `https://login-bridge.ironforged.dev/jwks.json`
- PKCE: enabled
- OIDC claims: `id` (the Discord user id, to match in policies); optionally `preferred_username` and `name`

## Develop and deploy

```sh
npm install
npm test
npm run deploy:doppler   # Doppler project ironforged-ci (Cloudflare token)
npm run secrets:doppler  # copies every secret in Doppler staging-login-bridge/prd to the Worker
```

Built with AI assistance (Claude Code).
