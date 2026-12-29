import { afterEach, beforeEach, describe, expect, test } from 'bun:test'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { isLinux, isMacOS } from './helpers/platform.js'

const cliPath = join(import.meta.dir, '..', 'src', 'cli.ts')

describe.if(isMacOS || isLinux)('CLI denial logging', () => {
  let dir: string
  let logPath: string

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'srt-cli-denials-'))
    logPath = join(dir, 'logs', 'denials.jsonl')
  })

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true })
  })

  function runCli(
    command: string[],
    mode: 'filtered' | 'unrestricted',
    output?: string,
  ) {
    const settingsPath = join(dir, 'settings.json')
    writeFileSync(
      settingsPath,
      JSON.stringify({
        network: { mode, allowedDomains: [], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      }),
    )
    const args = ['run', cliPath, '--settings', settingsPath]
    if (output) args.push('--denial-log-file', output)
    return spawnSync(process.execPath, [...args, '--', ...command], {
      encoding: 'utf8',
      env: { ...process.env, HOME: dir },
      timeout: 10000,
    })
  }

  function readDenials(): string[] {
    return readFileSync(logPath, 'utf8')
      .trim()
      .split('\n')
      .map(line => JSON.parse(line).denial)
  }

  test('persists a proxy denial and preserves the command exit code', () => {
    const result = runCli(
      ['curl', '--fail', '--max-time', '3', 'http://example.com'],
      'filtered',
      logPath,
    )
    expect(result.status).toBe(22)
    expect(readDenials()).toContainEqual(
      expect.stringContaining('deny network-outbound example.com:80'),
    )
    expect(result.stderr).toContain('[Sandbox] Logged ')
  })

  test.if(isMacOS)('creates and reports a temporary log by default', () => {
    const result = runCli(['true'], 'unrestricted')
    const temporaryLog = result.stderr.match(
      /\[Sandbox\] Denial log: (.+)/,
    )?.[1]
    try {
      expect(result.status).toBe(0)
      expect(temporaryLog).toContain('srt-denials-')
      expect(existsSync(temporaryLog!)).toBe(true)
    } finally {
      if (temporaryLog)
        rmSync(dirname(temporaryLog), { recursive: true, force: true })
    }
  })

  test.if(isMacOS)('captures a denied filesystem access as JSONL', () => {
    const deniedPath = join(dir, 'blocked-write.txt')
    const result = runCli(['touch', deniedPath], 'unrestricted', logPath)

    expect(result.status).toBe(1)
    expect(result.stderr).toContain(`[Sandbox] Denial log: ${logPath}`)
    expect(readDenials()).toContainEqual(expect.stringContaining(deniedPath))
  })
})
