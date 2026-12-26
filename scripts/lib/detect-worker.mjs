#!/usr/bin/env node
// Reads text on stdin and prints the hits as JSON. Only positions and rule ids cross the pipe.
import { readFileSync } from 'node:fs'
import { detect } from './detect.mjs'

const hits = detect(readFileSync(0, 'utf8')).map((finding) => ({ line: finding.line, rule: finding.rule }))
process.stdout.write(JSON.stringify(hits))
