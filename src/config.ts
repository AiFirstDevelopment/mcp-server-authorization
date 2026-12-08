// The addresses and names the example uses. Acme Billing is a made-up invoicing app: many companies use it, and each
// company's invoices must stay that company's.

/** This MCP server's address: the audience every token sent to it must name. */
export const SERVER = 'https://mcp.acme-billing.example/mcp'
/** Where this server publishes its protected resource metadata (RFC 9728). */
export const METADATA = 'https://mcp.acme-billing.example/.well-known/oauth-protected-resource/mcp'
/** The company's identity provider: it signs the tokens and runs the token, introspection and JWKS endpoints. */
export const ISSUER = 'https://login.acme-billing.example'
/** The payments API, a separate service with its own audience. */
export const PAYMENTS = 'https://payments.acme-billing.example'

/** The scopes this server knows. */
export const READ = 'invoices:read'
export const REFUND = 'invoices:refund'
/** The one scope the payments API needs for a refund. */
export const PAYMENTS_REFUND = 'payments:refund'

/** This MCP server's own client at the identity provider, used for token exchange and introspection. */
export const CLIENT_ID = 'mcp-billing'
/** Read when used, from the environment: never in the code. */
export const clientSecret = () => {
  const secret = process.env.MCP_CLIENT_SECRET
  if (!secret) throw new Error('MCP_CLIENT_SECRET is not set.')
  return secret
}
