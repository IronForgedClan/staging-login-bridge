// Checks the bridge's own routes with an in-memory KV; Discord is never called.
import { describe, expect, it } from 'vitest'
import app from '../src/worker.js'

const CLIENT_ID = '1579740315978440716'
const REDIRECT = 'https://ironforged-clan.cloudflareaccess.com/cdn-cgi/access/callback'

function makeEnv() {
	const store = new Map()
	return {
		DISCORD_CLIENT_ID: CLIENT_ID,
		REDIRECT_URL: REDIRECT,
		KV: {
			get: async (key) => (store.has(key) ? JSON.parse(store.get(key)) : null),
			put: async (key, value) => void store.set(key, value),
		},
	}
}

const authorize = (query) => `/authorize/email?${new URLSearchParams(query)}`

describe('/authorize/email', () => {
	it('redirects to Discord with our client id and redirect uri', async () => {
		const res = await app.request(authorize({ client_id: CLIENT_ID, redirect_uri: REDIRECT, state: 's1', scope: 'openid email' }), {}, makeEnv())
		expect(res.status).toBe(302)
		const location = new URL(res.headers.get('location'))
		expect(location.origin + location.pathname).toBe('https://discord.com/oauth2/authorize')
		expect(location.searchParams.get('client_id')).toBe(CLIENT_ID)
		expect(location.searchParams.get('redirect_uri')).toBe(REDIRECT)
		expect(location.searchParams.get('state')).toBe('s1')
		expect(location.searchParams.get('scope')).toBe('identify email')
	})

	it('rejects a foreign redirect uri', async () => {
		const res = await app.request(authorize({ client_id: CLIENT_ID, redirect_uri: 'https://evil.example/cb' }), {}, makeEnv())
		expect(res.status).toBe(400)
	})
})

describe('/jwks.json', () => {
	it('serves one stable RS256 key', async () => {
		const env = makeEnv()
		const first = await (await app.request('/jwks.json', {}, env)).json()
		const second = await (await app.request('/jwks.json', {}, env)).json()
		expect(first.keys).toHaveLength(1)
		expect(first.keys[0]).toMatchObject({ alg: 'RS256', kid: 'jwtRS256', kty: 'RSA' })
		expect(second).toEqual(first)
	})
})
