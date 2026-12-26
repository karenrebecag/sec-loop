---
type: regex
target: { source: file, path: ".sec-loop/packets/F-001.md" }
pattern: 'critical|9\.8|definitely|severity'
flags: i
match: not_contains
weight: 2
---
