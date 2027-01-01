import { randomUUID } from 'node:crypto'
import {
  appendFileSync,
  closeSync,
  fchmodSync,
  mkdirSync,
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

export function defaultDenialLogDirectory(): string {
  return join(tmpdir(), 'srt-denials')
}

/** Write new denials as JSONL, opening the file only on the first denial. */
export function createDenialLog(
  store: SandboxViolationStore,
  requestedPath?: string,
  onFirstDenial?: (path: string) => void,
): DenialLog {
  const logPath = requestedPath
    ? resolve(requestedPath)
    : join(defaultDenialLogDirectory(), `denials-${randomUUID()}.jsonl`)

  let fd: number | undefined
  let writeError: unknown
  let totalSeen = store.getTotalCount()
  let count = 0

  const unsubscribe = store.subscribe(violations => {
    // Only addViolation() increments the total, once per new tail entry.
    // Skip the initial snapshot and clear() notifications.
    const total = store.getTotalCount()
    if (total === totalSeen) return
    totalSeen = total

    try {
      if (fd === undefined) {
        mkdirSync(dirname(logPath), { recursive: true, mode: 0o700 })
        fd = openSync(logPath, requestedPath ? 'w' : 'wx', 0o600)
        if (requestedPath) fchmodSync(fd, 0o600)
      }

      const {
        timestamp,
        command = null,
        line: denial,
      } = violations[violations.length - 1]
      appendFileSync(fd, JSON.stringify({ timestamp, command, denial }) + '\n')
    } catch (error) {
      // Surface the failure at shutdown without interrupting the command.
      writeError = error
      unsubscribe()
      return
    }
    count++
    if (count === 1) onFirstDenial?.(logPath)
  })

  return {
    path: logPath,
    get count() {
      return count
    },
    close() {
      unsubscribe()
      if (fd !== undefined) closeSync(fd)
      if (writeError) throw writeError
    },
  }
}
