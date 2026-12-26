import { basename, extname } from 'node:path'

// Ways a test can stay green without checking anything, found by reading its text. These are
// the weakenings the pseudo-tested-code studies name most often: no real assertion, an error
// swallowed, the code under test replaced by a mock. A match is a reason for a person to open
// the file at that line, never a verdict.
// HACK: line patterns, not a parser, so a pattern inside a string or a comment also matches.
// Parse the test when warnings start being acted on without a person reading the line.

const RULES = [
  { rule: 'skipped', pattern: /\b(?:it|test|describe)\.(?:skip|todo|skipIf|runIf|fails)\b|\bx(?:it|test|describe)\s*\(|@pytest\.mark\.(?:skip|xfail)|\bt\.Skip(?:f|Now)?\(|@unittest\.(?:skip|expectedFailure)|@Disabled\b|@Ignore\b/g, message: 'the test, or part of it, is skipped or expected to fail' },
  { rule: 'tautology', pattern: /expect\(\s*(true|false|1|0|null)\s*\)\.(?:toBe|toEqual|toStrictEqual)\(\s*\1\s*\)|expect\(\s*true\s*\)\.toBeTruthy\(\)|\bassert(?:\.ok)?\(\s*true\s*[,)]|^[ \t]*assert\s+True\b|\bassertTrue\(\s*[Tt]rue\s*\)/gm, message: 'the assertion cannot fail' },
  { rule: 'swallowed-error', pattern: /\bcatch\s*(?:\([^)]*\))?\s*\{\s*(?:\/\/[^\n]*\s*)?\}|\bexcept\b[^\n:]*:\s*(?:#[^\n]*\s*)?pass\b/g, message: 'an error is caught and dropped, so a failure inside the block cannot fail the test' },
  { rule: 'retry', pattern: /\bretry\s*:\s*[1-9]|\.retries\(\s*[1-9]|jest\.retryTimes\(|@flaky\b|@pytest\.mark\.flaky/g, message: 'the test is retried until it passes' },
  { rule: 'revision-aware', pattern: /SEC_LOOP_SIDE|\bgit\s+rev-parse\b|\.git\/HEAD/g, message: 'the test can tell which revision it runs on' },
]
const MOCK = /\b(?:vi|jest)\.(?:mock|doMock|unstable_mockModule)\(\s*['"`]([^'"`]+)['"`]|\bmock\.patch(?:\.object)?\(\s*['"]([^'"]+)['"]/g

const stem = (path) => basename(path, extname(path))
const lineAt = (text, index) => text.slice(0, index).split('\n').length

// `changedCode` is the list of non-test files the patch changes: mocking one of them replaces
// the very code the test is there to exercise.
export function lintTest(path, text, changedCode = []) {
  const stems = new Set(changedCode.map(stem))
  const warnings = RULES.flatMap(({ rule, pattern, message }) => [...text.matchAll(pattern)].map((match) => ({ file: path, line: lineAt(text, match.index), rule, message })))
  for (const match of text.matchAll(MOCK)) {
    const target = match[1] ?? match[2]
    // A JS specifier names a file; a Python target is a dotted path whose module can be any segment.
    const names = match[1] ? [stem(target)] : target.split('.')
    if (names.some((name) => stems.has(name))) {
      warnings.push({ file: path, line: lineAt(text, match.index), rule: 'mocks-changed-code', message: `the test mocks "${target}", which the patch changes` })
    }
  }
  return warnings.toSorted((a, b) => a.line - b.line)
}
