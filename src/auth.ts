import { createRemoteJWKSet, jwtVerify, type JWTVerifyGetKey } from 'jose'
import { ISSUER, METADATA, READ, SERVER } from './config.js'

/** Who is calling, as the verified token says. Nothing here comes from the request body. */
export interface Caller {
  token: string
  userId: string
  /** The tenant: the company whose invoices this token may reach. */
  orgId: string
  scopes: string[]
  /** The app the person connected (Claude Code, an IDE, ...). */
  clientId: string
  expiresAt: number
}

// The identity provider's public keys, fetched from its JWKS endpoint and cached; a key it rotates in is fetched again.
const providerKeys = createRemoteJWKSet(new URL(`${ISSUER}/.well-known/jwks.json`))

/** The 401 every failed check gets: the header tells a client where to find the authorization server. */
export function unauthorized(error?: string): Response {
  const challenge = [`resource_metadata="${METADATA}"`, `scope="${READ}"`, ...(error === undefined ? [] : [`error="${error}"`])]
  return new Response(JSON.stringify({ error: error ?? 'unauthorized' }), {
    status: 401,
    headers: { 'Content-Type': 'application/json', 'WWW-Authenticate': `Bearer ${challenge.join(', ')}` },
  })
}

/** Check 1: the token is a JWT signed by our identity provider, issued for this server, and not expired. */
export async function authenticate(request: Request, keys: JWTVerifyGetKey = providerKeys): Promise<Caller | Response> {
  // The token is the part of the Authorization header after "Bearer " (the scheme's case doesn't matter).
  const match = /^Bearer (.+)$/i.exec(request.headers.get('Authorization') ?? '')
  if (match === null) return unauthorized()
  const token = match[1]

  try {
    // jwtVerify checks the signature against the provider's key named by the header's `kid`, then the claims:
    // `iss` must be our provider, `aud` must include this server, `exp` must be in the future (with 30 seconds of
    // allowance for clock difference), `typ` must be at+jwt (an access token, RFC 9068, not an ID token), and only
    // RS256 is accepted, so a token whose header says HS256, to have the public key used as an HMAC secret, is refused.
    const { payload } = await jwtVerify(token, keys, { issuer: ISSUER, audience: SERVER, algorithms: ['RS256'], typ: 'at+jwt', clockTolerance: 30 })

    // The claims this server relies on must be there. `org_id` is a custom claim the provider adds from the user's
    // account; `scope` is a space-separated list (Microsoft Entra ID calls it `scp`).
    if (typeof payload.sub !== 'string' || typeof payload.org_id !== 'string' || typeof payload.exp !== 'number') return unauthorized('invalid_token')

    return {
      token,
      userId: payload.sub,
      orgId: payload.org_id,
      scopes: typeof payload.scope === 'string' ? payload.scope.split(' ').filter(Boolean) : [],
      clientId: typeof payload.client_id === 'string' ? payload.client_id : '',
      expiresAt: payload.exp,
    }
  } catch {
    // A bad signature, another issuer or audience, an expired token or a malformed one: all the same answer.
    return unauthorized('invalid_token')
  }
}

/** The protected resource metadata (RFC 9728): which authorization server issues tokens for this server. */
export function protectedResourceMetadata(): Response {
  return Response.json({
    resource: SERVER,
    authorization_servers: [ISSUER],
    scopes_supported: [READ, 'invoices:refund'],
    bearer_methods_supported: ['header'],
  })
}
