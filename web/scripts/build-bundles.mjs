import { build } from 'vite'
import react from '@vitejs/plugin-react'
import { resolve, dirname } from 'path'
import { fileURLToPath } from 'url'
import { rmSync, mkdirSync } from 'fs'

const __dirname = dirname(fileURLToPath(import.meta.url))
const root = resolve(__dirname, '..')
const distDir = resolve(root, 'dist')

/**
 * Single lightweight UMD runtime bundle for Forge RBAC Perspective components
 * (`forge.rbac.zone`, `forge.rbac.gate`, `forge.rbac.escalation-host`) plus
 * shared React Context & opt-in Tier-2 rule overlay so all RBAC components
 * share one live session store and escalation event bus in memory.
 */
rmSync(distDir, { recursive: true, force: true })
mkdirSync(distDir, { recursive: true })

console.log('[forge-rbac] Building Perspective bundle: forge-rbac')
await build({
  configFile: false,
  root,
  plugins: [react({ jsxRuntime: 'classic' })],
  resolve: {
    alias: {
      '@': resolve(root, 'src'),
    },
  },
  define: {
    'process.env.NODE_ENV': JSON.stringify('production'),
    'process.env': JSON.stringify({}),
  },
  build: {
    outDir: distDir,
    emptyOutDir: false,
    sourcemap: false,
    cssCodeSplit: false,
    lib: {
      entry: resolve(root, 'src/entries/index.ts'),
      name: 'ForgeRbac',
      formats: ['umd'],
      fileName: () => 'forge-rbac.js',
    },
    rollupOptions: {
      external: ['react', 'react-dom', '@inductiveautomation/perspective-client'],
      output: {
        globals: {
          react: 'React',
          'react-dom': 'ReactDOM',
          '@inductiveautomation/perspective-client': 'PerspectiveClient',
        },
        assetFileNames: (assetInfo) => {
          if (assetInfo.name && assetInfo.name.endsWith('.css')) {
            return 'forge-rbac.css'
          }
          return 'assets/[name]-[hash][extname]'
        },
      },
    },
  },
})

console.log('[forge-rbac] Perspective bundle built successfully.')
