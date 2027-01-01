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
import { join } from 'node:path'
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
        // Bash probes this sysctl on startup, even for `true`.
        ignoreViolations: { '*': ['sysctl-read kern.iossupportversion'] },
      }),
    )
    const args = ['run', cliPath, '--settings', settingsPath]
    if (output) args.push('--denial-log-file', output)
    return spawnSync(process.execPath, [...args, '--', ...command], {
      encoding: 'utf8',
      env: { ...process.env, HOME: dir, TMPDIR: dir },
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

  test.if(isMacOS)('stays silent and creates no log for a clean run', () => {
    const result = runCli(['true'], 'unrestricted')
    expect(result.status).toBe(0)
    expect(result.stderr).not.toContain('[Sandbox] Denial log:')
    expect(result.stderr).not.toContain('[Sandbox] Logged ')
    expect(existsSync(join(dir, 'srt-denials'))).toBe(false)
  })

  test.if(isMacOS)('captures a denied filesystem access as JSONL', () => {
    const deniedPath = join(dir, 'blocked-write.txt')
    const result = runCli(['touch', deniedPath], 'unrestricted', logPath)

    expect(result.status).toBe(1)
    expect(result.stderr).toContain(`[Sandbox] Denial log: ${logPath}`)
    const denials = readDenials()
    expect(denials).toContainEqual(expect.stringContaining(deniedPath))
    expect(result.stderr).toContain(`[Sandbox] Logged ${denials.length} denial`)
  })

  test.if(isMacOS)(
    'reports a log failure once after the command finishes',
    () => {
      const result = runCli(
        [
          'sh',
          '-c',
          'touch "$1" "$2"; echo finished',
          'sh',
          join(dir, 'a'),
          join(dir, 'b'),
        ],
        'unrestricted',
        dir, // Opening a directory as a log file fails.
      )
      expect(result.stdout).toContain('finished')
      expect(result.status).toBe(1)
      expect(result.stderr.match(/EISDIR/g)).toHaveLength(1)
      expect(result.stderr).not.toContain('[Sandbox] Denial log:')
      expect(result.stderr).not.toContain('[Sandbox] Logged ')
    },
  )
})
