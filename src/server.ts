import { createMcpHandler, McpServer, requireScopes } from '@modelcontextprotocol/server'
import { z } from 'zod'
import { authenticate, protectedResourceMetadata, type Caller } from './auth.js'
import { METADATA, PAYMENTS, PAYMENTS_REFUND, READ, REFUND, SERVER } from './config.js'
import { exchangeToken, isActive } from './exchange.js'
import type { Invoices } from './invoices.js'
import type { JWTVerifyGetKey } from 'jose'

type Fetch = typeof fetch
const failed = (text: string) => ({ content: [{ type: 'text' as const, text }], isError: true })

/** The MCP server for one request, with the caller fixed: no tool takes a company or user as an argument. */
function build(caller: Caller, invoices: Invoices, fetchImpl: Fetch): McpServer {
  const server = new McpServer({ name: 'acme-billing', version: '1.0.0' })

  // Check 3: each tool declares the scopes it needs. The SDK refuses a call without them with a 403 step-up
  // challenge before the function below runs.
  server.registerTool('list_invoices', {
    description: "Lists your company's invoices.",
    inputSchema: {},
    scopeChallenge: requireScopes(READ),
  }, async () => {
    const rows = invoices.list(caller.orgId)
    return { content: [{ type: 'text' as const, text: rows.map((row) => `${row.id} ${row.customer} $${(row.cents / 100).toFixed(2)}${row.refunded ? ' (refunded)' : ''}`).join('\n') }] }
  })

  server.registerTool('refund_invoice', {
    description: 'Refunds one of your invoices in full. It cannot be undone.',
    inputSchema: { invoice: z.string().describe('The invoice id, as list_invoices gives it.') },
    annotations: { destructiveHint: true },
    scopeChallenge: requireScopes(READ, REFUND),
  }, async ({ invoice }) => {
    // Check 2: the invoice is looked up within the caller's company only.
    const found = invoices.get(caller.orgId, invoice)
    if (found === undefined) return failed(`No invoice ${invoice} in your company.`)
    if (found.refunded) return failed(`${found.id} is already refunded.`)
    // Claimed before the first await, so a second call for the same invoice already in flight is refused;
    // every failure below releases it.
    found.refunded = true
    const release = (text: string) => { found.refunded = false; return failed(text) }

    // Check 5: money moves, so ask the provider whether the token is still active, not just unexpired.
    let active: boolean
    try {
      active = await isActive(caller.token, fetchImpl)
    } catch {
      return release('Could not confirm your sign-in. Try again.')
    }
    if (!active) return release('Your sign-in was revoked. Connect the app again.')

    // Check 4: a token for the payments API, for this same user, then the call with it.
    let paymentsToken: string
    try {
      paymentsToken = await exchangeToken(caller.token, PAYMENTS, PAYMENTS_REFUND, fetchImpl)
    } catch {
      return release('The refund could not be authorized.')
    }
    let response: Response
    try {
      response = await fetchImpl(`${PAYMENTS}/refunds`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${paymentsToken}` },
        body: JSON.stringify({ invoice: found.id }),
      })
    } catch {
      // The request may have reached the payments API before failing, so the invoice stays claimed: a retry
      // must not refund twice. A person checks it.
      return failed('The refund may not have gone through. Check the invoice before trying again.')
    }
    if (!response.ok) return release(`The refund was refused: ${response.status}.`)

    return { content: [{ type: 'text' as const, text: `Refunded ${found.id}.` }] }
  })

  return server
}

/** The HTTP entry point: metadata, then check 1, then the MCP request with the verified caller. */
export function mcpServer(invoices: Invoices, options: { keys?: JWTVerifyGetKey; fetch?: Fetch } = {}) {
  const fetchImpl = options.fetch ?? fetch
  return async (request: Request): Promise<Response> => {
    const url = new URL(request.url)
    if (url.pathname === '/.well-known/oauth-protected-resource/mcp') return protectedResourceMetadata()

    // Check 1, before any MCP code runs.
    const caller = await authenticate(request, options.keys)
    if (caller instanceof Response) return caller

    // The SDK handles the MCP message; `authInfo` gives it the token's scopes for `requireScopes`.
    const handler = createMcpHandler(() => build(caller, invoices, fetchImpl))
    return handler.fetch(request, {
      authInfo: { token: caller.token, clientId: caller.clientId, scopes: caller.scopes, expiresAt: caller.expiresAt, resource: new URL(SERVER), resourceMetadataUrl: METADATA },
    })
  }
}
