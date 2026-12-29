import {
  appendFileSync,
  closeSync,
  fchmodSync,
  mkdirSync,
  mkdtempSync,
  openSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import type { SandboxViolationStore } from '../sandbox/sandbox-violation-store.js'

export interface DenialLog {
  path: string
  readonly count: number
  close(): void
}

/**
 * Stream every violation added to SRT's bounded in-memory store to JSONL.
 * The store notifies synchronously for each addition, so logging the newly
 * added tail preserves events even after the store rotates past 100 entries.
 */
export function createDenialLog(
  store: SandboxViolationStore,
  requestedPath?: string,
): DenialLog {
  const logPath = requestedPath
    ? resolve(requestedPath)
    : join(mkdtempSync(join(tmpdir(), 'srt-denials-')), 'denials.jsonl')

  mkdirSync(dirname(logPath), { recursive: true })
  const fd = openSync(logPath, 'w', 0o600)
  try {
    fchmodSync(fd, 0o600)
  } catch (error) {
    closeSync(fd)
    throw error
  }
  let totalSeen = store.getTotalCount()
  let count = 0

  const unsubscribe = store.subscribe(violations => {
    // subscribe() also reports the initial snapshot and clear() reports an
    // empty tail. Each addViolation() delivers exactly one new tail entry.
    const total = store.getTotalCount()
    const added = total - totalSeen
    if (added === 0) return

    for (const violation of violations.slice(-added)) {
      appendFileSync(
        fd,
        `${JSON.stringify({
          timestamp: violation.timestamp.toISOString(),
          command: violation.command ?? null,
          denial: violation.line,
        })}\n`,
      )
      count += 1
    }
    totalSeen = total
  })

  return {
    path: logPath,
    get count() {
      return count
    },
    close() {
      unsubscribe()
      closeSync(fd)
    },
  }
}
