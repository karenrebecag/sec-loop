export const CHECKLIST = ['source', 'sink', 'reachability', 'data_flow', 'no_sanitization']
export const ANSWERS = ['YES', 'NO', 'UNKNOWN']
export const VERDICTS = ['CORRECT', 'FALSE_POSITIVE', 'NUANCED', 'NEEDS_CODE']

const item = {
  type: 'object',
  additionalProperties: false,
  required: ['answer', 'evidence'],
  properties: { answer: { type: 'string', enum: ANSWERS }, evidence: { type: 'string' } },
}

export const VERDICT_SCHEMA = {
  name: 'finding_verdict',
  schema: {
    type: 'object',
    additionalProperties: false,
    required: ['restated_claim', 'checklist', 'verdict', 'needs_code', 'would_change_verdict', 'missed'],
    properties: {
      restated_claim: { type: 'string' },
      checklist: {
        type: 'object',
        additionalProperties: false,
        required: CHECKLIST,
        properties: Object.fromEntries(CHECKLIST.map((key) => [key, item])),
      },
      verdict: { type: 'string', enum: VERDICTS },
      needs_code: { type: 'array', items: { type: 'string' } },
      would_change_verdict: { type: 'string' },
      missed: { type: 'string' },
    },
  },
}

// Abliterator documents json_schema as strong guidance, not a guarantee, so the reply is
// validated here before anything downstream trusts its shape.
export function validateVerdict(value) {
  if (!value || typeof value !== 'object') return ['reply is not an object']
  const errors = []
  for (const key of ['restated_claim', 'would_change_verdict', 'missed']) {
    if (typeof value[key] !== 'string') errors.push(`${key} must be a string`)
  }
  if (!VERDICTS.includes(value.verdict)) errors.push(`verdict must be one of ${VERDICTS.join(', ')}`)
  if (!Array.isArray(value.needs_code) || value.needs_code.some((entry) => typeof entry !== 'string')) {
    errors.push('needs_code must be a list of strings')
  }
  const checklist = value.checklist && typeof value.checklist === 'object' ? value.checklist : {}
  for (const key of CHECKLIST) {
    const entry = checklist[key]
    if (!entry || !ANSWERS.includes(entry.answer) || typeof entry.evidence !== 'string') {
      errors.push(`checklist.${key} needs an answer (${ANSWERS.join('/')}) and evidence`)
    }
  }
  return errors
}

// The verdict has to follow from the checklist. A model that answers UNKNOWN to an item and
// still says CORRECT has not shown its work, and the caller should see that stated plainly.
export function consistencyWarnings(value) {
  const answers = CHECKLIST.map((key) => [key, value.checklist[key].answer])
  const notYes = answers.filter(([, answer]) => answer !== 'YES').map(([key, answer]) => `${key}=${answer}`)
  const anyNo = answers.some(([, answer]) => answer === 'NO')
  const warnings = []
  if (value.verdict === 'CORRECT' && notYes.length > 0) {
    warnings.push(`verdict is CORRECT but the checklist is not all YES (${notYes.join(', ')})`)
  }
  if (value.verdict === 'FALSE_POSITIVE' && !anyNo) {
    warnings.push('verdict is FALSE_POSITIVE but no checklist item is NO')
  }
  if (value.verdict === 'NEEDS_CODE' && value.needs_code.length === 0) {
    warnings.push('verdict is NEEDS_CODE but no function is named')
  }
  return warnings
}
