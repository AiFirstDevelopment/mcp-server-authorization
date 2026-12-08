import { CLIENT_ID, clientSecret, ISSUER } from './config.js'

type Fetch = typeof fetch

/** application/x-www-form-urlencoded, as RFC 6749 section 2.3.1 asks for the id and secret. */
const formEncode = (value: string) => new URLSearchParams({ v: value }).toString().slice(2)

/** The client's id and secret as HTTP Basic credentials, each form-encoded first. */
const basic = () => `Basic ${btoa(`${formEncode(CLIENT_ID)}:${formEncode(clientSecret())}`)}`

/**
 * Check 4: trade the caller's token for a new one issued for another API, for the same user (OAuth 2.0 Token
 * Exchange, RFC 8693). The caller's token is sent only to the identity provider that issued it, never to the API.
 */
export async function exchangeToken(subjectToken: string, resource: string, scope: string, fetchImpl: Fetch = fetch): Promise<string> {
  const response = await fetchImpl(`${ISSUER}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Authorization: basic() },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: subjectToken,
      subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      resource,
      scope,
    }),
  })

  // The provider answers an exchange it refuses with 400 and an OAuth error, e.g. invalid_target or invalid_scope.
  // That body is for the server's log, not for the tool result the model reads.
  if (!response.ok) {
    console.error('Token exchange refused', response.status, await response.text())
    throw new Error(`Token exchange refused: ${response.status}`)
  }

  const body = (await response.json()) as { access_token: string; issued_token_type: string; expires_in: number }
  return body.access_token
}

/**
 * Check 5, for a risky action: ask the provider whether the token is still active (Token Introspection, RFC 7662).
 * A JWT stays valid until it expires even after the person disconnects the app; introspection catches that.
 */
export async function isActive(token: string, fetchImpl: Fetch = fetch): Promise<boolean> {
  const response = await fetchImpl(`${ISSUER}/oauth/introspect`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Authorization: basic() },
    body: new URLSearchParams({ token, token_type_hint: 'access_token' }),
  })
  // A provider that can't answer is not a revoked token: the caller says so, and still refuses to act.
  if (!response.ok) throw new Error(`Introspection failed: ${response.status}`)
  return ((await response.json()) as { active: boolean }).active === true
}
