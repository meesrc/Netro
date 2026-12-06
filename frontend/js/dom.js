// Small DOM helpers shared by the views. Views build their markup once from a
// template string and then update the affected nodes in sync(); there is no
// virtual DOM.

const entities = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }

/** Escapes text for use inside an HTML template string. */
export const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => entities[c])

/** Collects the descendants marked with data-ref="name" into { name: element }. */
export function refs(root) {
  const out = {}
  for (const el of root.querySelectorAll('[data-ref]')) out[el.dataset.ref] = el
  return out
}

/** Sets textContent only when it changed, to avoid needless repaints. */
export function setText(el, text) {
  text = String(text)
  if (el.textContent !== text) el.textContent = text
}

// Stroke icons drawn on a 24px grid, inlined to avoid an icon font.
const paths = {
  dashboard: 'M3 13a9 9 0 1 1 18 0M12 13l4-5M5 19h14',
  servers: 'M4 5h16v6H4zM4 13h16v6H4zM8 8h.01M8 16h.01',
  settings:
    'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-2.8 1.2V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-2.9-1.2l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0-1.2-2.8H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.2-2.9l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 2.8-1.2V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 2.9 1.2l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0 1.2 2.8h.1a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z',
  rules: 'M6 3v6a6 6 0 0 0 6 6h6M6 9v12M15 12l3 3-3 3',
  logs: 'M5 4h14v16H5zM9 9h6M9 13h6M9 17h3',
  refresh: 'M20 11a8 8 0 0 0-14.3-4.5L4 8M4 4v4h4M4 13a8 8 0 0 0 14.3 4.5L20 16M20 20v-4h-4',
  power: 'M12 3v9M6.3 6.3a8 8 0 1 0 11.4 0',
  plus: 'M12 5v14M5 12h14',
  edit: 'M4 20h4L19 9l-4-4L4 16zM14 6l4 4',
  trash: 'M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v5M14 11v5',
  bolt: 'M13 3 5 14h6l-1 7 8-11h-6z',
  copy: 'M9 9h11v11H9zM5 15V4h11',
  up: 'M12 19V5M6 11l6-6 6 6',
  down: 'M12 5v14M6 13l6 6 6-6',
  shield: 'M12 3 4 6v6c0 4.5 3.4 8 8 9 4.6-1 8-4.5 8-9V6z',
  close: 'M6 6l12 12M18 6 6 18',
  check: 'M5 12.5 10 17l9-10',
  chevron: 'M6 9l6 6 6-6',
  link: 'M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1',
}

/** Returns the SVG markup for a named icon. */
export const icon = (name) =>
  `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${paths[name]}"/></svg>`

/**
 * Keeps keyboard focus inside root (a dialog) while it is open: Tab from the
 * last control goes to the first, Shift+Tab the other way, and focus that
 * has ended up outside is brought back in. Returns a function that ends
 * this and hands focus back to where it was before the dialog opened.
 */
export function trapFocus(root) {
  const previous = document.activeElement
  const controls = () =>
    [...root.querySelectorAll('a[href], button, input, select, textarea, summary, [tabindex]')].filter(
      // Not disabled, not taken out of the Tab order, and actually shown
      // (hidden sections and closed <details> have no layout box).
      (el) => !el.disabled && el.tabIndex >= 0 && el.offsetParent !== null,
    )
  const onKey = (e) => {
    if (e.key !== 'Tab') return
    const items = controls()
    if (items.length === 0) {
      e.preventDefault()
      return
    }
    const first = items[0]
    const last = items[items.length - 1]
    const at = document.activeElement
    const inside = root.contains(at)
    if (e.shiftKey ? !inside || at === first : !inside || at === last) {
      e.preventDefault()
      ;(e.shiftKey ? last : first).focus()
    }
  }
  // Capturing, so that it runs before anything on the page behind.
  document.addEventListener('keydown', onKey, true)
  return () => {
    document.removeEventListener('keydown', onKey, true)
    if (previous && previous.isConnected && typeof previous.focus === 'function') previous.focus()
  }
}
