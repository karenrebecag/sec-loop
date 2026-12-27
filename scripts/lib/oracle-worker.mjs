// Runs one oracle evaluation off the main thread, so the caller can kill it when a pattern
// backtracks without end. The name of each pattern is posted before it is matched: a thread
// stuck inside a match can no longer say where it is.
import { parentPort, workerData } from 'node:worker_threads'
import { OracleError, evaluateOracle } from './oracle.mjs'

try {
  const result = evaluateOracle(workerData, { onPattern: (name) => parentPort.postMessage({ type: 'pattern', name }) })
  parentPort.postMessage({ type: 'result', result })
} catch (error) {
  parentPort.postMessage({ type: 'error', known: error instanceof OracleError, message: error.message })
}
