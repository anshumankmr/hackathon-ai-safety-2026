import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

const here = path.dirname(fileURLToPath(import.meta.url))

function dataDirectory() {
  const flag = process.argv.indexOf('--data')
  const chosen = flag >= 0 ? process.argv[flag + 1] : process.env.DATA_DIR
  return path.resolve(here, chosen || 'sample')
}

function readRuns(dir) {
  if (!fs.existsSync(dir)) return []
  return fs.readdirSync(dir)
    .filter((name) => name.endsWith('_verified.jsonl'))
    .sort()
    .map((file) => ({
      name: file.slice(0, -'_verified.jsonl'.length),
      file,
    }))
}

function verifiedData() {
  const dir = dataDirectory()
  return {
    name: 'verified-jsonl',
    configureServer(server) {
      server.middlewares.use('/api/runs', (req, res) => {
        const runs = readRuns(dir)
        const url = new URL(req.url || '/', 'http://127.0.0.1')
        const name = url.searchParams.get('name')
        res.setHeader('Content-Type', 'application/json')
        if (!name) {
          res.end(JSON.stringify({ dir, runs }))
          return
        }
        const match = runs.find((run) => run.name === name)
        if (!match) {
          res.statusCode = 404
          res.end(JSON.stringify({ error: 'Unknown run' }))
          return
        }
        const text = fs.readFileSync(path.join(dir, match.file), 'utf8')
        const rows = text.split('\n').filter((line) => line.trim()).map((line) => JSON.parse(line))
        res.end(JSON.stringify(rows))
      })
    },
  }
}

function repoDocs() {
  const runsDir = path.resolve(here, '../runs')
  return {
    name: 'repo-docs',
    configureServer(server) {
      server.middlewares.use('/api/docs', (req, res) => {
        const url = new URL(req.url || '/', 'http://127.0.0.1')
        const name = url.searchParams.get('name')
        res.setHeader('Content-Type', 'application/json')
        if (!fs.existsSync(runsDir)) {
          res.end(JSON.stringify(name ? { error: 'missing' } : { files: [] }))
          return
        }
        if (!name) {
          const files = fs.readdirSync(runsDir).filter((item) => item.endsWith('.md')).sort()
          res.end(JSON.stringify({ files }))
          return
        }
        if (name !== path.basename(name) || !name.endsWith('.md')) {
          res.statusCode = 400
          res.end(JSON.stringify({ error: 'bad name' }))
          return
        }
        const file = path.join(runsDir, name)
        if (!fs.existsSync(file)) {
          res.statusCode = 404
          res.end(JSON.stringify({ error: 'missing' }))
          return
        }
        res.end(JSON.stringify({ name, markdown: fs.readFileSync(file, 'utf8') }))
      })
    },
  }
}

export default defineConfig({
  plugins: [react(), verifiedData(), repoDocs()],
  server: { host: '127.0.0.1', port: 5173 },
})
