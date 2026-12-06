const units = ['B', 'KB', 'MB', 'GB', 'TB']

/** Splits a byte count into a short number and its unit, e.g. ["1.4", "MB"]. */
export function bytes(n) {
  let i = 0
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024
    i++
  }
  // Rounding can reach the next step ("1024 KB", "10.00 MB"): then that one is used.
  if (i > 0 && i < units.length - 1 && Number(n.toFixed(0)) >= 1024) {
    n /= 1024
    i++
  }
  let digits = i === 0 || n >= 100 ? 0 : n >= 10 ? 1 : 2
  if (digits > 0 && Number(n.toFixed(digits)) >= (digits === 2 ? 10 : 100)) digits--
  return [n.toFixed(digits), units[i]]
}

export const bytesText = (n) => bytes(n).join(' ')

const pad = (v) => String(v).padStart(2, '0')

/** Formats elapsed milliseconds as h:mm:ss (or m:ss under an hour). */
export function duration(ms) {
  const total = Math.max(0, Math.floor(ms / 1000))
  const h = Math.floor(total / 3600)
  const m = Math.floor((total % 3600) / 60)
  const s = total % 60
  return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${m}:${pad(s)}`
}

/** Formats a Unix-millisecond timestamp as HH:MM:SS. */
export function clock(ms) {
  const d = new Date(ms)
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}
