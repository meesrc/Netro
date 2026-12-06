// Tiny i18n: one flat dictionary per language (lang/*.js) and the current
// locale. Every key of en.js must exist in every other one
// (checkDictionaries warns at startup otherwise).
import de from './lang/de.js'
import en from './lang/en.js'
import fr from './lang/fr.js'
import ja from './lang/ja.js'
import ko from './lang/ko.js'
import ru from './lang/ru.js'
import zh from './lang/zh.js'

const dictionaries = { zh, en, ja, ko, ru, fr, de }

// The languages, in the order they are offered, each under its own name.
// The same ids are in internal/config (Languages) and in tray.go.
export const locales = [
  { id: 'zh', label: '简体中文', tag: 'zh-CN' },
  { id: 'en', label: 'English', tag: 'en' },
  { id: 'ja', label: '日本語', tag: 'ja' },
  { id: 'ko', label: '한국어', tag: 'ko' },
  { id: 'ru', label: 'Русский', tag: 'ru' },
  { id: 'fr', label: 'Français', tag: 'fr' },
  { id: 'de', label: 'Deutsch', tag: 'de' },
]

/** The language of ours that a system language ("ja-JP", "zh-Hant-TW") stands for; English when none does. */
export function localeFor(systemLanguage) {
  const base = String(systemLanguage ?? '').toLowerCase().split('-')[0]
  return base in dictionaries ? base : 'en'
}

// The choice is kept in the settings (data/config.json), like everything
// else, not in the web view's own storage. Until they are loaded, and when
// nothing was chosen, the system's language decides.
let current = localeFor(navigator.language)
const listeners = new Set()

export const locale = () => current

/** Returns the text for key in the current language. */
export const t = (key) => dictionaries[current][key] ?? en[key] ?? key

/** Switches language and notifies listeners so the UI can rebuild itself. */
export function setLocale(next) {
  if (!(next in dictionaries) || next === current) return
  current = next
  applyLang()
  for (const fn of listeners) fn()
}

export const onLocaleChange = (fn) => listeners.add(fn)

export function applyLang() {
  document.documentElement.lang = locales.find((l) => l.id === current)?.tag ?? 'en'
}

/** Without a compiler nothing else catches a key missing from one language. */
export function checkDictionaries() {
  for (const [id, dictionary] of Object.entries(dictionaries)) {
    for (const key of Object.keys(en)) if (!(key in dictionary)) console.warn(`i18n: "${key}" is missing in ${id}`)
    for (const key of Object.keys(dictionary)) if (!(key in en)) console.warn(`i18n: "${key}" is in ${id} but not in en`)
  }
}