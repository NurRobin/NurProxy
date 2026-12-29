import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { extname, join } from 'node:path'
import { brotliCompressSync, constants as zlib, gzipSync } from 'node:zlib'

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

const COMPRESSIBLE = new Set(['.js', '.css', '.html', '.svg', '.json', '.txt', '.webmanifest'])
// Below this, gzip/brotli framing eats most of the gain.
const COMPRESS_MIN_BYTES = 1024
// The build fails when the entry chunk grows past this (raw bytes): the first
// visit downloads it before anything renders.
const ENTRY_CHUNK_LIMIT = 400 * 1024

function listFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? listFiles(join(dir, e.name)) : [join(dir, e.name)])
}

const kB = (n: number) => `${(n / 1024).toFixed(1)} kB`

// Writes a .gz (level 9) and .br (quality 11) next to every text asset in
// dist/. The orchestrator embeds dist/ and serves the variant the browser
// accepts (web/handler.go); brotli only reaches browsers over HTTPS, gzip
// covers plain http://host:8080. Then checks and reports what a first visit
// transfers: index.html plus the scripts and styles it references.
function precompressAndReport() {
  return {
    name: 'precompress-and-report',
    apply: 'build' as const,
    closeBundle() {
      const sizes = new Map<string, { raw: number; gz: number; br: number }>()
      for (const file of listFiles('dist')) {
        if (!COMPRESSIBLE.has(extname(file))) continue
        const raw = readFileSync(file)
        let gz = raw.length
        let br = raw.length
        if (raw.length >= COMPRESS_MIN_BYTES) {
          const gzData = gzipSync(raw, { level: 9 })
          const brData = brotliCompressSync(raw, {
            params: {
              [zlib.BROTLI_PARAM_QUALITY]: 11,
              [zlib.BROTLI_PARAM_MODE]: zlib.BROTLI_MODE_TEXT,
              [zlib.BROTLI_PARAM_SIZE_HINT]: raw.length,
            },
          })
          if (gzData.length < raw.length) { writeFileSync(`${file}.gz`, gzData); gz = gzData.length }
          if (brData.length < raw.length) { writeFileSync(`${file}.br`, brData); br = brData.length }
        }
        sizes.set(file.replace(/^dist[\\/]/, '').replace(/\\/g, '/'), { raw: raw.length, gz, br })
      }

      const html = readFileSync('dist/index.html', 'utf8')
      const initial = ['index.html', ...[...html.matchAll(/(?:src|href)="\/(assets\/[^"]+)"/g)].map((m) => m[1])]
      const entry = html.match(/<script type="module"[^>]*src="\/(assets\/[^"]+)"/)?.[1]
      const total = { raw: 0, gz: 0, br: 0 }
      for (const name of initial) {
        const s = sizes.get(name)
        if (!s) continue
        total.raw += s.raw; total.gz += s.gz; total.br += s.br
      }
      const chunks = [...sizes.keys()].filter((n) => n.endsWith('.js')).length
      console.log(`\nindex.html and the files it references: ${initial.length} files, ${kB(total.raw)} raw, ${kB(total.gz)} gzip, ${kB(total.br)} brotli (${chunks} JS chunks in total)`)
      const entrySize = entry ? sizes.get(entry)?.raw ?? 0 : 0
      if (entrySize > ENTRY_CHUNK_LIMIT) {
        throw new Error(`entry chunk ${entry} is ${kB(entrySize)}, over the ${kB(ENTRY_CHUNK_LIMIT)} limit: load the new code lazily`)
      }
    },
  }
}

export default defineConfig({
  plugins: [react(), tailwindcss(), preserveDistPlaceholder(), precompressAndReport()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    rolldownOptions: {
      output: {
        // Vite 8 bundles with Rolldown: codeSplitting.groups replaces the
        // deprecated manualChunks/advancedChunks. The framework libraries go
        // into one vendor chunk that keeps its hash across releases which
        // only change NurProxy's own code.
        codeSplitting: {
          groups: [
            {
              name: 'vendor',
              test: /[\\/]node_modules[\\/](react|react-dom|react-router|react-router-dom|scheduler|i18next|react-i18next|i18next-browser-languagedetector|cookie|set-cookie-parser|html-parse-stringify|void-elements|use-sync-external-store)[\\/]/,
            },
          ],
        },
      },
    },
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
