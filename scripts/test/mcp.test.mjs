import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const SERVER = join(dirname(fileURLToPath(import.meta.url)), '..', 'mcp-server.mjs')
const META = {
  'io.modelcontextprotocol/protocolVersion': '2026-07-28',
  'io.modelcontextprotocol/clientInfo': { name: 'test', version: '1' },
  'io.modelcontextprotocol/clientCapabilities': {},
}

function project() {
  const root = mkdtempSync(join(tmpdir(), 'sec-loop-mcp-'))
  mkdirSync(join(root, '.sec-loop', 'packets'), { recursive: true })
  const scopeText = JSON.stringify({ version: 2, authorized_by: 'owner', authorized_at: '2027-01-01', expires: '2999-01-01T00:00:00Z', targets: ['local:./'], out_of_scope: ['local:./.env'], deny_defaults: { cloud_metadata: true, sensitive_tlds: true }, rules: ['local code and tests only'] })
  writeFileSync(join(root, '.sec-loop', 'scope.json'), scopeText)
  writeFileSync(join(root, '.sec-loop', 'scope.sha256'), `${createHash('sha256').update(scopeText).digest('hex')}\n`)
  const token = ['ghp', 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8'].join('_')
  writeFileSync(join(root, '.sec-loop', 'packets', 'F-1.md'), `## Claim\nThe token is logged.\n\n## Code\nconst token = "${token}"\n`)
  return root
}

// Sends the requests in order and resolves with the responses keyed by id.
function converse(root, requests) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [SERVER], { env: { ...process.env, CLAUDE_PROJECT_DIR: root, SEC_LOOP_ABLITERATOR_KEY: 'not-a-real-key' } })
    const wanted = requests.filter((request) => request.id !== undefined).length
    const responses = {}
    let buffer = ''
    child.stdout.on('data', (chunk) => {
      buffer += chunk
      const lines = buffer.split('\n')
      buffer = lines.pop()
      for (const line of lines.filter(Boolean)) {
        const message = JSON.parse(line)
        if (message.id !== undefined) responses[message.id] = message
      }
      if (Object.keys(responses).length === wanted) child.kill()
    })
    child.on('error', reject)
    child.on('close', () => resolve(responses))
    for (const request of requests) child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', ...request })}\n`)
  })
}

const call = { name: 'judge_finding', arguments: { packet: '.sec-loop/packets/F-1.md' } }

test('mcp: a client that opens with the 2025 handshake gets the refusal as structured content', async () => {
  const root = project()
  try {
    const responses = await converse(root, [
      { id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } } },
      { method: 'notifications/initialized' },
      { id: 2, method: 'tools/call', params: call },
    ])
    const result = responses[2].result.structuredContent
    assert.equal(result.status, 'refused')
    assert.deepEqual(result.secret_hits.map((hit) => hit.rule).filter((rule) => rule.includes('github')), ['github-token', 'gitleaks:github-pat'])
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('mcp: a client that speaks the stateless 2026-07-28 protocol is served without a handshake', async () => {
  const root = project()
  try {
    const responses = await converse(root, [
      { id: 1, method: 'server/discover', params: { _meta: META } },
      { id: 2, method: 'tools/call', params: { ...call, _meta: META } },
    ])
    assert.ok(responses[1].result.supportedVersions.includes('2026-07-28'))
    assert.equal(responses[2].result.structuredContent.status, 'refused')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
