import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { writeFileSync } from 'node:fs'

const apiTarget = process.env.NP_API_TARGET || 'http://localhost:8080'

// emptyOutDir wipes dist/ (including the committed .gitkeep that keeps the dir
// present on fresh clones so `//go:embed all:dist` compiles). Re-create it after
// each build so it never shows up as a spurious deletion in git.
function preserveDistPlaceholder() {
  return {
    name: 'preserve-dist-placeholder',
    closeBundle() {
      try { writeFileSync('dist/.gitkeep', '') } catch { /* ignore */ }
    },
  }
}

export default defineConfig({
  plugins: [react(), tailwindcss(), preserveDistPlaceholder()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
  server: {
    // Allow the web root plus the repo-root wiki/ (for ?raw markdown imports),
    // without exposing the rest of the parent directory over the dev server.
    fs: { allow: ['.', '../wiki'] },
    proxy: {
      // NP_API_TARGET points the dev server at another orchestrator, e.g. the
      // dev sandbox when it had to fall back from :8080.
      '/api': {
        target: apiTarget,
        changeOrigin: true,
        // The orchestrator rejects cookie-authenticated mutations whose Origin
        // differs from its own host. changeOrigin only rewrites Host, so the
        // browser's dev-server Origin would make every POST/PUT/DELETE a 403.
        configure: (proxy) => {
          proxy.on('proxyReq', (req) => {
            if (req.getHeader('origin')) req.setHeader('origin', apiTarget)
          })
        },
      },
    },
  },
})
