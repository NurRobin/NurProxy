import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import { i18nReady } from './lib/i18n'
import App from './App.tsx'
import { ThemeProvider } from './lib/theme'
import { ToastProvider } from './components/Toast'
import { HelpProvider } from './components/HelpPanel'
import { UIVariantProvider } from './lib/ui-variant'
import { installChunkReload } from './lib/chunk-reload'
import { hasUnsavedEdits } from './lib/useUnsavedGuard'

installChunkReload(hasUnsavedEdits)

// Render once the active language is loaded, so no raw keys flash.
void i18nReady.then(() => {
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <ThemeProvider>
        <ToastProvider>
          <UIVariantProvider>
            <HelpProvider>
              <App />
            </HelpProvider>
          </UIVariantProvider>
        </ToastProvider>
      </ThemeProvider>
    </StrictMode>,
  )
})
