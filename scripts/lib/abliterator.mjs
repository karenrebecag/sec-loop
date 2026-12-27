// Client for Abliterator's OpenAI-compatible Chat Completions endpoint.
// Behavior follows https://abliterator.ai/docs/chat-completions, /docs/errors and /docs/rate-limits.

export const BASE_URL = 'https://abliterator.ai/v1'
export const MODELS = {
  flash: 'deepseek-v4.1-flash-abliterated',
  pro: 'kimi-k3.1-pro-abliterated',
}

// Version-less names each tier answers to (https://abliterator.ai/docs/models#aliases).
const ALIASES = {
  flash: 'deepseek-abliterated',
  pro: 'kimi-abliterated',
}

const REQUEST_TIMEOUT_MS = 280_000
const MODELS_TIMEOUT_MS = 10_000
const MAX_ATTEMPTS = 3
const MAX_WAIT_MS = 30_000
// Their docs: retry 429 and 502 only. 400, 401, 402, 403 and 404 fail the same way again.
const RETRYABLE = new Set([429, 502])

export class AbliteratorError extends Error {
  constructor(message, status) {
    super(message)
    this.name = 'AbliteratorError'
    this.status = status
  }
}

function waitFor(response, attempt) {
  const header = Number(response.headers.get('retry-after'))
  const ms = Number.isFinite(header) && header > 0 ? header * 1000 : 1000 * 2 ** attempt
  return Math.min(ms, MAX_WAIT_MS)
}

async function errorMessage(response) {
  try {
    const body = await response.json()
    return (body && body.error && body.error.message) || `HTTP ${response.status}`
  } catch {
    return `HTTP ${response.status}`
  }
}

// `maxTokens` is required on purpose: without it Abliterator reserves credit for the model's
// whole output limit, and reasoning tokens count against the same budget.
export async function chat({ apiKey, model, messages, maxTokens, effort, schema, deps = {} }) {
  const { fetchImpl = fetch, sleep = (ms) => new Promise((done) => setTimeout(done, ms)), baseUrl = BASE_URL } = deps
  if (!apiKey) throw new AbliteratorError('no Abliterator API key is configured', 401)

  const body = {
    model,
    messages,
    max_tokens: maxTokens,
    reasoning_effort: effort,
    ...(schema ? { response_format: { type: 'json_schema', json_schema: { name: schema.name, schema: schema.schema } } } : {}),
  }

  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt += 1) {
    let response
    try {
      response = await fetchImpl(`${baseUrl}/chat/completions`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${apiKey}`,
          'content-type': 'application/json',
          'x-abl-app': 'sec-loop',
        },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      })
    } catch (error) {
      throw new AbliteratorError(`could not reach Abliterator: ${error.name === 'TimeoutError' ? 'timed out' : error.message}`, 0)
    }

    if (response.ok) {
      const data = await response.json()
      const choice = data.choices && data.choices[0]
      return {
        model: data.model || model,
        content: (choice && choice.message && choice.message.content) || '',
        finishReason: choice ? choice.finish_reason : null,
        costUsd: data.usage && typeof data.usage.cost === 'number' ? data.usage.cost : null,
      }
    }

    if (RETRYABLE.has(response.status) && attempt < MAX_ATTEMPTS - 1) {
      await sleep(waitFor(response, attempt))
      continue
    }
    throw new AbliteratorError(await errorMessage(response), response.status)
  }
  throw new AbliteratorError('retries exhausted', 0)
}

// GET /v1/models needs no key (https://abliterator.ai/docs/models). Returns the canonical ID that
// answers to the tier's alias, or null when the list cannot be read: the caller already holds
// the error that sent it here, and that one is the error worth reporting.
export async function currentModel(tier, deps = {}) {
  const { fetchImpl = fetch, baseUrl = BASE_URL } = deps
  try {
    const response = await fetchImpl(`${baseUrl}/models`, { signal: AbortSignal.timeout(MODELS_TIMEOUT_MS) })
    if (!response.ok) return null
    const body = await response.json()
    const models = body && Array.isArray(body.data) ? body.data : []
    const entry = models.find((model) => model && Array.isArray(model.aliases) && model.aliases.includes(ALIASES[tier]))
    return entry && typeof entry.id === 'string' ? entry.id : null
  } catch {
    return null
  }
}
