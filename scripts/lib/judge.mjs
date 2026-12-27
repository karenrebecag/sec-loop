import { readFileSync, statSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { AbliteratorError, MODELS, chat } from './abliterator.mjs'
import { MAX_PACKET_BYTES, PACKET_DIR, isPacketPath, opinionLines } from './packet.mjs'
import { resolveInside } from './paths.mjs'
import { scanForSecrets } from './scan.mjs'
import { loadScope } from './scope.mjs'
import { scopeBindingDecision } from './scope-guard.mjs'
import { VERDICT_SCHEMA, consistencyWarnings, validateVerdict } from './verdict.mjs'

const PROMPT_FILE = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'skills', 'judge', 'references', 'judge-prompt.md')

// Output budget includes reasoning tokens. Effort is set explicitly because the Pro model
// defaults to its maximum, which is the most expensive setting.
const TIERS = {
  flash: { model: MODELS.flash, maxTokens: 16_384, effort: 'high' },
  pro: { model: MODELS.pro, maxTokens: 16_384, effort: 'high' },
}

function refused(reason, extra = {}) {
  return { status: 'refused', reason, ...extra }
}

// Every gate that protects what leaves the machine lives here, in code, so it holds whether or
// not the model that wrote the packet followed its instructions.
export async function judgePacket({ root, packetPath, tier = 'flash', apiKey, deps = {} }) {
  const settings = TIERS[tier]
  if (!settings) return refused(`unknown tier "${tier}": use flash or pro`)
  if (!apiKey) return refused('no Abliterator key is configured: set it with /plugin configure sec-loop, or use the blind-judge agent')

  const scope = loadScope(root, (deps.now || Date.now)())
  if (!scope.ok) return refused(`not authorized: ${scope.reason}`)
  const binding = scopeBindingDecision(root)
  if (!binding.ok) return refused(`not authorized: ${binding.reason}`)

  const resolved = resolveInside(root, packetPath)
  if (!resolved || !isPacketPath(resolved.rel)) {
    return refused(`the packet must be a .md file under ${PACKET_DIR}/`)
  }
  if (statSync(resolved.abs).size > MAX_PACKET_BYTES) {
    return refused(`the packet is larger than ${MAX_PACKET_BYTES} bytes: send only the code on the path`)
  }
  const packet = readFileSync(resolved.abs, 'utf8')

  const secrets = (deps.scan || scanForSecrets)(packet)
  if (secrets.error) return refused(`the secret scan failed, so nothing was sent: ${secrets.error}`)
  if (secrets.hits.length > 0) {
    return refused('the packet contains what looks like a credential', { secret_hits: secrets.hits })
  }

  const opinions = opinionLines(packet)
  if (opinions.length > 0) {
    return refused('the packet states an opinion about the finding; the judge must not see one', { opinion_lines: opinions })
  }

  let reply
  try {
    reply = await chat({
      apiKey,
      model: settings.model,
      maxTokens: settings.maxTokens,
      effort: settings.effort,
      schema: VERDICT_SCHEMA,
      messages: [{ role: 'user', content: `${readFileSync(PROMPT_FILE, 'utf8')}\n${packet}` }],
      deps,
    })
  } catch (error) {
    if (error instanceof AbliteratorError) return { status: 'error', reason: error.message, http_status: error.status }
    throw error
  }

  const base = { model: reply.model, cost_usd: reply.costUsd }
  if (reply.finishReason === 'length') {
    return { status: 'cut_off', reason: 'the reply hit the output limit before it finished', ...base }
  }
  let parsed
  try {
    parsed = JSON.parse(reply.content)
  } catch {
    return { status: 'invalid_reply', reason: 'the reply was not valid JSON', ...base }
  }
  const errors = validateVerdict(parsed)
  if (errors.length > 0) return { status: 'invalid_reply', reason: errors.join('; '), ...base }

  return { status: 'judged', ...base, ...parsed, consistency_warnings: consistencyWarnings(parsed) }
}
