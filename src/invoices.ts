/** One invoice. `orgId` is the company it belongs to. */
export interface Invoice { id: string; orgId: string; customer: string; cents: number; refunded: boolean }

/**
 * Check 2: every read takes the tenant as its first argument and filters on it. There is no function that reads an
 * invoice without an orgId, so no tool can forget to pass one. In a database this is `WHERE org_id = ?` on every query.
 */
export class Invoices {
  constructor(private readonly rows: Invoice[]) {}

  /** The company's invoices. */
  list(orgId: string): Invoice[] {
    return this.rows.filter((row) => row.orgId === orgId)
  }

  /** One of the company's invoices. Another company's invoice id finds nothing, the same as an id that doesn't exist. */
  get(orgId: string, id: string): Invoice | undefined {
    return this.rows.find((row) => row.orgId === orgId && row.id === id)
  }
}
