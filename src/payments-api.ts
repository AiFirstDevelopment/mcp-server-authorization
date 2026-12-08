import { jwtVerify, type JWTVerifyGetKey } from 'jose'
import { ISSUER, PAYMENTS, PAYMENTS_REFUND } from './config.js'

/** One line of the payments API's audit log. */
export interface AuditLine { user: string; org: string; via: string; invoice: string }

/**
 * The payments API, a separate service. It accepts only a token issued for itself, and it checks the tenant again:
 * a refund for an invoice of another company is refused even with a valid token.
 */
export function paymentsApi(keys: JWTVerifyGetKey, invoiceOrg: (invoice: string) => string | undefined, audit: AuditLine[]) {
  return async (request: Request): Promise<Response> => {
    const token = (request.headers.get('Authorization') ?? '').replace(/^Bearer /i, '')

    let claims
    try {
      // Audience PAYMENTS: the MCP server's own token, forwarded unchanged, names the MCP server and fails here.
      ;({ payload: claims } = await jwtVerify(token, keys, { issuer: ISSUER, audience: PAYMENTS, algorithms: ['RS256'], typ: 'at+jwt' }))
    } catch {
      return new Response('invalid_token', { status: 401, headers: { 'WWW-Authenticate': 'Bearer error="invalid_token"' } })
    }
    if (typeof claims.scope !== 'string' || !claims.scope.split(' ').includes(PAYMENTS_REFUND)) {
      return new Response('insufficient_scope', { status: 403, headers: { 'WWW-Authenticate': `Bearer error="insufficient_scope", scope="${PAYMENTS_REFUND}"` } })
    }

    // The tenant, checked again on this side.
    const { invoice } = (await request.json()) as { invoice: string }
    if (invoiceOrg(invoice) !== claims.org_id) return new Response('not found', { status: 404 })

    // `act` (RFC 8693 section 4.1) names who is acting for the user: the MCP server. The audit line keeps both.
    const actor = (claims.act as { sub?: string } | undefined)?.sub ?? 'unknown'
    audit.push({ user: String(claims.sub), org: String(claims.org_id), via: actor, invoice })
    return Response.json({ refunded: invoice })
  }
}
