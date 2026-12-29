import { describe, expect, it } from 'bun:test'
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { SandboxViolationStore } from '../src/sandbox/sandbox-violation-store.js'
import { createDenialLog } from '../src/utils/denial-log.js'

describe('denial log', () => {
  it('writes every violation exactly once as JSONL', () => {
    const dir = mkdtempSync(join(tmpdir(), 'srt-denial-log-test-'))
    const output = join(dir, 'nested', 'denials.jsonl')
    const store = new SandboxViolationStore()
    const log = createDenialLog(store, output)

    try {
      store.addViolation({
        line: 'deny file-read-data /private/secret',
        command: 'cat /private/secret',
        timestamp: new Date('2026-01-02T03:04:05.000Z'),
      })
      store.addViolation({
        line: 'deny file-write-create /private/output',
        command: 'touch /private/output',
        timestamp: new Date('2026-01-02T03:04:06.000Z'),
      })
      const records = readFileSync(output, 'utf8')
        .trim()
        .split('\n')
        .map(line => JSON.parse(line))
      expect(log.count).toBe(2)
      expect(statSync(output).mode & 0o777).toBe(0o600)
      expect(records).toEqual([
        {
          timestamp: '2026-01-02T03:04:05.000Z',
          command: 'cat /private/secret',
          denial: 'deny file-read-data /private/secret',
        },
        {
          timestamp: '2026-01-02T03:04:06.000Z',
          command: 'touch /private/output',
          denial: 'deny file-write-create /private/output',
        },
      ])
    } finally {
      log.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('retains all events when the upstream store rotates its in-memory tail', () => {
    const dir = mkdtempSync(join(tmpdir(), 'srt-denial-log-rotation-'))
    const store = new SandboxViolationStore()
    const log = createDenialLog(store, join(dir, 'denials.jsonl'))
    try {
      for (let i = 0; i < 150; i++) {
        store.addViolation({
          line: `deny file-read-data /blocked/${i}`,
          timestamp: new Date(),
        })
      }
      expect(store.getCount()).toBe(100)
      expect(log.count).toBe(150)
      const records = readFileSync(log.path, 'utf8').trim().split('\n')
      expect(records).toHaveLength(150)
      expect(JSON.parse(records[0]!).denial).toEndWith('/blocked/0')
      expect(JSON.parse(records[149]!).denial).toEndWith('/blocked/149')
    } finally {
      log.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
