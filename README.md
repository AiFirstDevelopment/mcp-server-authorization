# MCP server authorization after sign-in

The complete code from the article [Authorization in an MCP server after sign-in](https://joelstevick.com/blog/mcp-server-authorization-after-sign-in):
the five checks an MCP server makes on every request once the user has signed in, in TypeScript, with tests.

The example is a made-up invoicing app, Acme Billing. Its MCP server has two tools: `list_invoices` and
`refund_invoice`. The refund moves money through a separate payments API.

| Check | What it does | Code |
| --- | --- | --- |
| 1. Audience | Verifies the JWT's signature, issuer, audience, type and expiry; 401 with the metadata address otherwise | `src/auth.ts` |
| 2. Tenant | Takes the company from the token, never from the request; every read filters on it | `src/invoices.ts` |
| 3. Scope | Each tool declares its scopes; a missing one gets a 403 step-up challenge | `src/server.ts` |
| 4. Downstream | Exchanges the user's token for one issued to the payments API (RFC 8693), never forwards it | `src/exchange.ts`, `src/payments-api.ts` |
| 5. Revocation | Asks the provider whether the token is still active before moving money (RFC 7662) | `src/exchange.ts` |

`src/decode.ts` shows how to read a JWT's header and claims, and why that is not verifying it.

## Run the tests

```sh
npm ci
npm test
```

Node 20 or later. The tests start a fake identity provider that signs real RS256 tokens, and call the server with the
official MCP SDK client (`@modelcontextprotocol/client`). They print the headers and decoded tokens the article shows.

## Using it for real

The addresses in `src/config.ts` are placeholders. Point `ISSUER`, `SERVER` and `PAYMENTS` at your own identity
provider and services, and set `MCP_CLIENT_SECRET` in the environment for the server's own client credentials.
Whether your provider supports token exchange (RFC 8693) and introspection (RFC 7662), and how it names the scope and
tenant claims, depends on the provider.
