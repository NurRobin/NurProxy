import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';
import LanguageDetector from 'i18next-browser-languagedetector';

export const LANGUAGES = [
  { code: 'en', label: 'English' },
  { code: 'de', label: 'Deutsch' },
] as const;

type Lang = (typeof LANGUAGES)[number]['code'];

// Each language is its own chunk: a browser only downloads the one it shows.
// Both files carry every key, so the English fallback is never needed while
// German is active and stays unloaded.
const LOADERS: Record<Lang, () => Promise<{ default: Record<string, unknown> }>> = {
  en: () => import('../locales/en.json'),
  de: () => import('../locales/de.json'),
};

function supported(code: string | undefined): Lang {
  const base = (code ?? '').toLowerCase().split('-')[0];
  return LANGUAGES.find((l) => l.code === base)?.code ?? 'en';
}

async function ensureLoaded(lng: Lang) {
  if (i18n.hasResourceBundle(lng, 'translation')) return;
  const { default: bundle } = await LOADERS[lng]();
  i18n.addResourceBundle(lng, 'translation', bundle, true, true);
}

/** Switches the UI language once its texts are loaded, so nothing shows raw keys. */
export async function changeLanguage(code: string) {
  const lng = supported(code);
  await ensureLoaded(lng);
  await i18n.changeLanguage(lng);
}

/** Resolves when the detected language is loaded; main.tsx renders after it. */
export const i18nReady: Promise<void> = i18n
  .use(LanguageDetector)
  .use(initReactI18next)
  .init({
    resources: {},
    partialBundledLanguages: true,
    fallbackLng: 'en',
    supportedLngs: LANGUAGES.map((l) => l.code),
    interpolation: { escapeValue: false },
    detection: {
      order: ['localStorage', 'navigator'],
      lookupLocalStorage: 'nurproxy-lang',
      caches: ['localStorage'],
    },
    react: { useSuspense: false },
  })
  .then(() => changeLanguage(i18n.language))
  .catch(() => changeLanguage('en'))
  // Still render without texts rather than not at all; a missing chunk after
  // an upgrade reloads the page (lib/chunk-reload.ts).
  .catch(() => undefined);

export default i18n;
