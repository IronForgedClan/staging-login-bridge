// Discord -> OpenID Connect bridge for Cloudflare Access.
// Derived from Erisa/discord-oidc-worker (MIT, see LICENSE). Changes: config comes from Worker
// vars/secrets instead of config.json; the guild and role lookups (and the bot token) are gone,
// since Access only needs to match Discord user ids.
import { Hono } from 'hono'
import * as jose from 'jose'

const keyAlgorithm = {
	name: 'RSASSA-PKCS1-v1_5',
	modulusLength: 2048,
	publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
	hash: { name: 'SHA-256' },
}

const importAlgorithm = { name: 'RSASSA-PKCS1-v1_5', hash: { name: 'SHA-256' } }

// The key pair lives in KV so every isolate signs and publishes the same key.
async function loadOrGenerateKeyPair(KV) {
	const stored = await KV.get('keys', { type: 'json' })
	if (stored !== null) {
		return {
			publicKey: await crypto.subtle.importKey('jwk', stored.publicKey, importAlgorithm, true, ['verify']),
			privateKey: await crypto.subtle.importKey('jwk', stored.privateKey, importAlgorithm, true, ['sign']),
		}
	}

	const keyPair = await crypto.subtle.generateKey(keyAlgorithm, true, ['sign', 'verify'])
	await KV.put('keys', JSON.stringify({
		privateKey: await crypto.subtle.exportKey('jwk', keyPair.privateKey),
		publicKey: await crypto.subtle.exportKey('jwk', keyPair.publicKey),
	}))
	return keyPair
}

// DISCORD_ALLOWED_USERS (Worker secret, from Doppler) lists who may log in, as
// {[discordId,label],[discordId,label]}. Labels are for the humans editing the list; only ids count.
function parseAllowedUsers(raw) {
	return new Set([...String(raw ?? '').matchAll(/\[\s*(\d+)\s*,[^\]]*\]/g)].map((m) => m[1]))
}

const app = new Hono()

app.get('/authorize/email', (c) => {
	// Reject anything that is not Access calling with our own client and callback.
	if (c.req.query('client_id') !== c.env.DISCORD_CLIENT_ID
		|| c.req.query('redirect_uri') !== c.env.REDIRECT_URL) {
		return c.text('Bad request.', 400)
	}

	const params = new URLSearchParams({
		client_id: c.env.DISCORD_CLIENT_ID,
		redirect_uri: c.env.REDIRECT_URL,
		response_type: 'code',
		scope: 'identify email',
		state: c.req.query('state') ?? '',
		// Skip Discord's consent screen for users who already authorised the app.
		prompt: 'none',
	})
	return c.redirect('https://discord.com/oauth2/authorize?' + params)
})

app.post('/token', async (c) => {
	const { code } = await c.req.parseBody()
	if (typeof code !== 'string') return c.text('Bad request.', 400)

	const tokenResp = await fetch('https://discord.com/api/v10/oauth2/token', {
		method: 'POST',
		body: new URLSearchParams({
			client_id: c.env.DISCORD_CLIENT_ID,
			client_secret: c.env.DISCORD_CLIENT_SECRET,
			redirect_uri: c.env.REDIRECT_URL,
			code,
			grant_type: 'authorization_code',
			scope: 'identify email',
		}),
		headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
	})
	const token = await tokenResp.json()
	if (!tokenResp.ok || !token.access_token) return c.text('Bad request.', 400)

	const user = await fetch('https://discord.com/api/v10/users/@me', {
		headers: { Authorization: 'Bearer ' + token.access_token },
	}).then((res) => res.json())
	// An unverified email must not be accepted as an identity.
	if (!user.verified) return c.text('Bad request.', 400)
	// Fails closed: an unset or empty list lets nobody in.
	if (!parseAllowedUsers(c.env.DISCORD_ALLOWED_USERS).has(user.id)) return c.text('Not allowed.', 403)

	let preferred_username = user.username
	if (user.discriminator && user.discriminator !== '0') preferred_username += `#${user.discriminator}`

	const idToken = await new jose.SignJWT({
		iss: 'https://cloudflare.com',
		preferred_username,
		...user,
		name: user.global_name ?? user.username,
	})
		.setProtectedHeader({ alg: 'RS256', kid: 'jwtRS256' })
		.setExpirationTime('1h')
		.setAudience(c.env.DISCORD_CLIENT_ID)
		.sign((await loadOrGenerateKeyPair(c.env.KV)).privateKey)

	return c.json({ ...token, scope: 'identify email', id_token: idToken })
})

app.get('/jwks.json', async (c) => {
	const { publicKey } = await loadOrGenerateKeyPair(c.env.KV)
	return c.json({
		keys: [{ alg: 'RS256', kid: 'jwtRS256', ...(await crypto.subtle.exportKey('jwk', publicKey)) }],
	})
})

export default app
