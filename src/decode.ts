/**
 * Reads what a JWT says, without checking it. A JWT is three base64url parts joined by dots: a header, a payload and a
 * signature. Decoding the first two is only reading; anyone can write a token that decodes. Never decide anything on a
 * decoded token: use `authenticate` (auth.ts), which checks the signature first.
 */
export function decodeJwt(token: string): { header: Record<string, unknown>; payload: Record<string, unknown> } {
  const parts = token.split('.')
  if (parts.length !== 3) throw new Error('A JWT has three parts separated by dots.')

  // base64url is base64 with - and _ in place of + and /, and no padding.
  const json = (part: string) => {
    const base64 = part.replace(/-/g, '+').replace(/_/g, '/')
    const bytes = Uint8Array.from(atob(base64), (char) => char.charCodeAt(0))
    return JSON.parse(new TextDecoder().decode(bytes))
  }

  return { header: json(parts[0]), payload: json(parts[1]) }
}
