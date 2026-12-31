// Keep PostgreSQL's 64-bit IDs intact for pagination and correlation with operation logs.
const identifiers = new Set(['id', 'incident_id', 'next_before_id', 'reference'])

export function parsedPage<T = unknown>(raw: string): T {
  return JSON.parse(raw, (key: string, value: unknown, context?: { source?: string }) => {
    if (identifiers.has(key) && value != null && !Number.isSafeInteger(value)) {
      if (!context?.source || !/^\d+$/.test(context.source)) {
        throw new Error('无法读取精确的审计编号')
      }
      return BigInt(context.source)
    }
    return value
  })
}
