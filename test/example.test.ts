// Runs the example for real: a fake identity provider signs real RS256 JWTs, and an MCP client from the official SDK
// calls the server. No network: every fetch is routed in process.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify, SignJWT } from 'jose'
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client'
import { ISSUER, PAYMENTS, SERVER } from '../src/config.js'
import { decodeJwt } from '../src/decode.js'
import { Invoices } from '../src/invoices.js'
import { mcpServer } from '../src/server.js'
import { paymentsApi, type AuditLine } from '../src/payments-api.js'

process.env.MCP_CLIENT_SECRET ??= 'test-secret'
const { privateKey, publicKey } = await generateKeyPair('RS256')
const jwk = { ...(await exportJWK(publicKey)), kid: 'key-1', alg: 'RS256' }
const keys = createLocalJWKSet({ keys: [jwk] })
const revoked = new Set<string>()
let providerDown = false
let lastExchange: Record<string, unknown> | null = null
let lastIssued = ''

/** A token as the provider would issue it. */
async function issue(claims: Record<string, unknown>, audience = SERVER, seconds = 3600, signer = privateKey) {
  return new SignJWT(claims).setProtectedHeader({ alg: 'RS256', kid: 'key-1', typ: 'at+jwt' }).setIssuer(ISSUER).setAudience(audience)
    .setIssuedAt().setExpirationTime(Math.floor(Date.now() / 1000) + seconds).setJti(crypto.randomUUID()).sign(signer)
}
const alice = (scope: string) => issue({ sub: 'user-alice', org_id: 'org-acme', scope, client_id: 'claude-code' })

/** The fake provider's token endpoint (token exchange only) and introspection endpoint. */
async function provider(request: Request): Promise<Response> {
  if (providerDown) return new Response('unavailable', { status: 503 })
  const form = new URLSearchParams(await request.text())
  if (request.headers.get('Authorization') !== `Basic ${btoa('mcp-billing:test-secret')}`) return Response.json({ error: 'invalid_client' }, { status: 401 })
  const subject = form.get('subject_token') ?? form.get('token') ?? ''
  let claims
  try { ({ payload: claims } = await jwtVerify(subject, keys, { issuer: ISSUER, audience: SERVER })) } catch { claims = null }

  if (request.url.endsWith('/oauth/introspect')) return Response.json({ active: claims !== null && !revoked.has(String(claims.jti)) })

  // The exchange: a live subject token for this server, with invoices:refund, may become a payments:refund token.
  lastExchange = Object.fromEntries(form)
  if (claims === null || revoked.has(String(claims.jti))) return Response.json({ error: 'invalid_request' }, { status: 400 })
  if (form.get('resource') !== PAYMENTS) return Response.json({ error: 'invalid_target' }, { status: 400 })
  if (form.get('scope') !== 'payments:refund' || !String(claims.scope).split(' ').includes('invoices:refund')) return Response.json({ error: 'invalid_scope' }, { status: 400 })
  const seconds = Math.min(300, Number(claims.exp) - Math.floor(Date.now() / 1000))
  const token = await issue({ sub: claims.sub, org_id: claims.org_id, scope: 'payments:refund', act: { sub: 'mcp-billing' } }, PAYMENTS, seconds)
  lastIssued = token
  return Response.json({ access_token: token, issued_token_type: 'urn:ietf:params:oauth:token-type:access_token', token_type: 'Bearer', expires_in: seconds })
}

function world() {
  const invoices = new Invoices([
    { id: 'inv-1', orgId: 'org-acme', customer: 'Northwind', cents: 120000, refunded: false },
    { id: 'inv-2', orgId: 'org-acme', customer: 'Contoso', cents: 45000, refunded: false },
    { id: 'inv-9', orgId: 'org-globex', customer: 'Initech', cents: 99900, refunded: false },
  ])
  const audit: AuditLine[] = []
  const payments = paymentsApi(keys, (id) => invoices.list('org-acme').concat(invoices.list('org-globex')).find((row) => row.id === id)?.orgId, audit)
  const route: typeof fetch = async (input, init) => {
    const request = new Request(input as string, init)
    if (request.url.startsWith(ISSUER)) return provider(request)
    if (request.url.startsWith(PAYMENTS)) return payments(request)
    return mcp(request)
  }
  const mcp = mcpServer(invoices, { keys, fetch: route })
  return { invoices, audit, mcp, route }
}

async function client(mcp: (r: Request) => Promise<Response>, token: string) {
  const transport = new StreamableHTTPClientTransport(new URL(SERVER), {
    fetch: (input, init) => mcp(new Request(String(input instanceof Request ? input.url : input), init)),
    requestInit: { headers: { Authorization: `Bearer ${token}` } },
  })
  const made = new Client({ name: 'test', version: '1.0.0' })
  await made.connect(transport)
  return made
}
const call = (name: string, args: Record<string, unknown>) => ({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } })
const raw = (mcp: (r: Request) => Promise<Response>, token: string | null, body: unknown) => mcp(new Request(SERVER, {
  method: 'POST', body: JSON.stringify(body),
  headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
}))
const text = (result: unknown) => ((result as { content: { text: string }[] }).content[0].text)

test('decodeJwt reads the header and payload', async () => {
  const token = await alice('invoices:read')
  const { header, payload } = decodeJwt(token)
  console.log(JSON.stringify({ header, payload }, null, 2))
  assert.equal(header.alg, 'RS256')
  assert.equal(payload.org_id, 'org-acme')
  assert.equal(payload.aud, SERVER)
})

test('check 1: no token, a wrong audience, an expired token, a forged signature, alg none: all 401 with the metadata address', async () => {
  const { mcp } = world()
  const { privateKey: forger } = await generateKeyPair('RS256')
  const none = `${btoa(JSON.stringify({ alg: 'none' })).replace(/=+$/, '')}.${btoa(JSON.stringify({ iss: ISSUER, aud: SERVER, sub: 'x', org_id: 'org-globex', exp: 9999999999 })).replace(/=+$/, '')}.`
  for (const token of [null, await issue({ sub: 'user-alice', org_id: 'org-acme', scope: 'invoices:read' }, PAYMENTS), await issue({ sub: 'user-alice', org_id: 'org-acme', scope: 'invoices:read' }, SERVER, -120), await issue({ sub: 'user-alice', org_id: 'org-acme', scope: 'invoices:read' }, SERVER, 3600, forger), none]) {
    const response = await raw(mcp, token, call('list_invoices', {}))
    assert.equal(response.status, 401)
    assert.match(response.headers.get('WWW-Authenticate') ?? '', /resource_metadata="https:\/\/mcp\.acme-billing\.example\/\.well-known\/oauth-protected-resource\/mcp"/)
  }
  console.log('401 header:', (await raw(mcp, null, call('list_invoices', {}))).headers.get('WWW-Authenticate'))
  const metadata = await mcp(new Request('https://mcp.acme-billing.example/.well-known/oauth-protected-resource/mcp'))
  console.log('metadata:', JSON.stringify(await metadata.json()))
})

test('check 2: the tenant comes from the token; another company invoice is not found', async () => {
  const { mcp } = world()
  const mine = await client(mcp, await alice('invoices:read invoices:refund'))
  const listed = text(await mine.callTool({ name: 'list_invoices', arguments: {} }))
  assert.match(listed, /inv-1/)
  assert.doesNotMatch(listed, /inv-9/)
  const other = await mine.callTool({ name: 'refund_invoice', arguments: { invoice: 'inv-9' } })
  assert.equal((other as { isError?: boolean }).isError, true)
  assert.equal(text(other), 'No invoice inv-9 in your company.')
})

test('check 3: a read-only token calling refund_invoice gets the 403 step-up challenge, and nothing is refunded', async () => {
  const { mcp, invoices } = world()
  const response = await raw(mcp, await alice('invoices:read'), call('refund_invoice', { invoice: 'inv-1' }))
  assert.equal(response.status, 403)
  console.log('403 header:', response.headers.get('WWW-Authenticate'))
  assert.match(response.headers.get('WWW-Authenticate') ?? '', /insufficient_scope/)
  assert.match(response.headers.get('WWW-Authenticate') ?? '', /invoices:refund/)
  assert.equal(invoices.get('org-acme', 'inv-1')?.refunded, false)
})

test('check 4: the refund goes through token exchange; the payments API sees its own audience and the actor', async () => {
  const { mcp, audit, invoices } = world()
  const mine = await client(mcp, await alice('invoices:read invoices:refund'))
  const result = await mine.callTool({ name: 'refund_invoice', arguments: { invoice: 'inv-1' } })
  assert.equal(text(result), 'Refunded inv-1.')
  assert.equal(invoices.get('org-acme', 'inv-1')?.refunded, true)
  assert.deepEqual(audit, [{ user: 'user-alice', org: 'org-acme', via: 'mcp-billing', invoice: 'inv-1' }])
  console.log('exchanged token:', JSON.stringify(decodeJwt(lastIssued).payload, null, 2))
  console.log('exchange request:', JSON.stringify({ ...lastExchange, subject_token: '…' }))
})

test('check 4: the MCP token forwarded unchanged to the payments API is refused with 401', async () => {
  const { route } = world()
  const response = await route(`${PAYMENTS}/refunds`, { method: 'POST', headers: { Authorization: `Bearer ${await alice('invoices:read invoices:refund')}` }, body: JSON.stringify({ invoice: 'inv-1' }) })
  assert.equal(response.status, 401)
})

test('check 5: after the grant is revoked, an unexpired token cannot refund', async () => {
  const { mcp, invoices } = world()
  const token = await alice('invoices:read invoices:refund')
  revoked.add(String(decodeJwt(token).payload.jti))
  const mine = await client(mcp, token)
  const listed = text(await mine.callTool({ name: 'list_invoices', arguments: {} }))
  assert.match(listed, /inv-1/) // reading still works until the token expires
  const refused = await mine.callTool({ name: 'refund_invoice', arguments: { invoice: 'inv-2' } })
  assert.equal(text(refused), 'Your sign-in was revoked. Connect the app again.')
  assert.equal(invoices.get('org-acme', 'inv-2')?.refunded, false)
})

test('check 5: when the provider cannot answer introspection, the refund is refused without claiming a revocation', async () => {
  const { mcp, invoices } = world()
  const mine = await client(mcp, await alice('invoices:read invoices:refund'))
  providerDown = true
  try {
    const refused = await mine.callTool({ name: 'refund_invoice', arguments: { invoice: 'inv-1' } })
    assert.equal(text(refused), 'Could not confirm your sign-in. Try again.')
  } finally {
    providerDown = false
  }
  assert.equal(invoices.get('org-acme', 'inv-1')?.refunded, false)
})

test('two refunds of the same invoice at once: one goes through, the other is refused', async () => {
  const { mcp, audit } = world()
  const mine = await client(mcp, await alice('invoices:read invoices:refund'))
  const results = await Promise.all([1, 2].map(() => mine.callTool({ name: 'refund_invoice', arguments: { invoice: 'inv-1' } })))
  assert.deepEqual(results.map(text).sort(), ['Refunded inv-1.', 'inv-1 is already refunded.'])
  assert.equal(audit.length, 1)
})

test('check 1: the Bearer scheme is matched whatever its case', async () => {
  const { mcp } = world()
  const response = await mcp(new Request(SERVER, {
    method: 'POST', body: JSON.stringify(call('list_invoices', {})),
    headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', Authorization: `bearer ${await alice('invoices:read')}` },
  }))
  assert.equal(response.status, 200)
})
