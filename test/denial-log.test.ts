import { describe, expect, it } from 'bun:test'
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { SandboxViolationStore } from '../src/sandbox/sandbox-violation-store.js'
import { createDenialLog } from '../src/utils/denial-log.js'

describe('denial log', () => {
  it('shares a temporary directory but creates a separate file per session on demand', () => {
    const store = new SandboxViolationStore()
    const first = createDenialLog(store)
    const second = createDenialLog(store)
    try {
      expect(dirname(first.path)).toBe(join(tmpdir(), 'srt-denials'))
      expect(dirname(second.path)).toBe(dirname(first.path))
      expect(first.path).not.toBe(second.path)
      expect(existsSync(first.path)).toBe(false)
      expect(existsSync(second.path)).toBe(false)
      store.addViolation({
        line: 'deny file-read-data /blocked',
        timestamp: new Date(),
      })
      expect(statSync(first.path).mode & 0o777).toBe(0o600)
      expect(statSync(second.path).mode & 0o777).toBe(0o600)
    } finally {
      first.close()
      second.close()
      rmSync(first.path, { force: true })
      rmSync(second.path, { force: true })
    }
  })

  it('leaves an existing file untouched until the first new denial', () => {
    const dir = mkdtempSync(join(tmpdir(), 'srt-denial-existing-'))
    const output = join(dir, 'denials.jsonl')
    writeFileSync(output, 'old log', { mode: 0o644 })
    const store = new SandboxViolationStore()
    store.addViolation({ line: 'old denial', timestamp: new Date() })
    try {
      const clean = createDenialLog(store, output)
      store.clear()
      clean.close()
      expect(readFileSync(output, 'utf8')).toBe('old log')

      const log = createDenialLog(store, output)
      const timestamp = new Date()
      store.addViolation({ line: 'new denial', timestamp })
      log.close()
      expect(statSync(output).mode & 0o777).toBe(0o600)
      expect(JSON.parse(readFileSync(output, 'utf8'))).toEqual({
        timestamp: timestamp.toISOString(),
        command: null,
        denial: 'new denial',
      })
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('writes every violation exactly once as JSONL', () => {
    const dir = mkdtempSync(join(tmpdir(), 'srt-denial-log-test-'))
    const output = join(dir, 'nested', 'denials.jsonl')
    const store = new SandboxViolationStore()
    const announced: string[] = []
    const log = createDenialLog(store, output, path => announced.push(path))

    try {
      expect(existsSync(dirname(output))).toBe(false)
      expect(announced).toEqual([])
      store.addViolation({
        line: 'deny file-read-data /private/secret',
        command: 'cat /private/secret',
        timestamp: new Date('2026-01-02T03:04:05.000Z'),
      })
      expect(announced).toEqual([output])
      store.addViolation({
        line: 'deny file-write-create /private/output',
        command: 'touch /private/output',
        timestamp: new Date('2026-01-02T03:04:06.000Z'),
      })
      const records = readFileSync(output, 'utf8')
        .trim()
        .split('\n')
        .map(line => JSON.parse(line))
      expect(announced).toEqual([output])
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
