import { afterEach, beforeEach, describe, expect, test } from 'bun:test'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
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
  let temp: string
  let logPath: string

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'srt-cli-denials-'))
    temp = join(dir, 'tmp')
    mkdirSync(temp)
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
      env: {
        ...process.env,
        HOME: dir,
        TMPDIR: temp,
        CLAUDE_CODE_TMPDIR: '',
        CLAUDE_TMPDIR: '',
      },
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
    expect(result.stderr).not.toContain('Missing END')
    expect(result.stderr).not.toContain('[Sandbox] Denial log:')
    expect(result.stderr).not.toContain('[Sandbox] Logged ')
    expect(existsSync(join(temp, 'srt-denials'))).toBe(false)
  })

  test.if(isMacOS)(
    'allows native temp files but protects the default log directory',
    () => {
      const logs = join(temp, 'srt-denials')
      const result = runCli(
        ['sh', '-c', 'touch "$TMPDIR/ok" && mkdir "$TMPDIR/srt-denials"'],
        'filtered',
      )
      expect(existsSync(join(temp, 'ok'))).toBe(true)
      expect(result.status).toBe(1)
      expect(result.stderr).toContain(`[Sandbox] Denial log: ${logs}/`)
      expect(
        runCli(['touch', join(logs, 'spoof')], 'filtered', logPath).status,
      ).toBe(1)
      expect(readDenials()).toContainEqual(
        expect.stringContaining(join(logs, 'spoof')),
      )
    },
  )

  test.if(isMacOS)(
    'Python can check disk space and process pool limits without denials',
    () => {
      const result = runCli(
        [
          'python3',
          '-B',
          '-c',
          'import os, shutil; assert shutil.disk_usage(".").total > 0; assert os.sysconf("SC_SEM_NSEMS_MAX") >= 256',
        ],
        'filtered',
        logPath,
      )
      expect(result.status).toBe(0)
      expect(existsSync(logPath)).toBe(false)
    },
  )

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
