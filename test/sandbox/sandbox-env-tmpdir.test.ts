import { describe, it, expect, beforeEach, afterEach } from 'bun:test'
import {
  generateProxyEnvVars,
  getDefaultWritePaths,
} from '../../src/sandbox/sandbox-utils.js'
import { isMacOS } from '../helpers/platform.js'

describe('generateProxyEnvVars: TMPDIR', () => {
  const saved = {
    TMPDIR: process.env.TMPDIR,
    CLAUDE_CODE_TMPDIR: process.env.CLAUDE_CODE_TMPDIR,
    CLAUDE_TMPDIR: process.env.CLAUDE_TMPDIR,
  }

  beforeEach(() => {
    delete process.env.TMPDIR
    delete process.env.CLAUDE_CODE_TMPDIR
    delete process.env.CLAUDE_TMPDIR
  })

  afterEach(() => {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  })

  it('reads CLAUDE_CODE_TMPDIR for TMPDIR', () => {
    process.env.CLAUDE_CODE_TMPDIR = '/tmp/claude-1001'
    expect(generateProxyEnvVars()).toContain('TMPDIR=/tmp/claude-1001')
  })

  it('falls back to CLAUDE_TMPDIR when CLAUDE_CODE_TMPDIR is unset', () => {
    process.env.CLAUDE_TMPDIR = '/tmp/legacy'
    expect(generateProxyEnvVars()).toContain('TMPDIR=/tmp/legacy')
  })

  it('prefers CLAUDE_CODE_TMPDIR over CLAUDE_TMPDIR when both set', () => {
    process.env.CLAUDE_CODE_TMPDIR = '/tmp/claude-1001'
    process.env.CLAUDE_TMPDIR = '/tmp/legacy'
    expect(generateProxyEnvVars()).toContain('TMPDIR=/tmp/claude-1001')
  })

  it('uses the platform fallback when no temp directory is set', () => {
    const dir = isMacOS ? '/tmp' : '/tmp/claude'
    expect(generateProxyEnvVars()).toContain('TMPDIR=' + dir)
    expect(getDefaultWritePaths()).toContain(dir)
  })

  it.if(isMacOS)(
    'grants the selected directory, including an explicit override',
    () => {
      process.env.TMPDIR = '/var/folders/test/T/'
      expect(generateProxyEnvVars()).toContain('TMPDIR=/var/folders/test/T/')
      expect(getDefaultWritePaths()).toContain('/var/folders/test/T/')
      process.env.CLAUDE_CODE_TMPDIR = '/tmp/override'
      expect(getDefaultWritePaths()).toContain('/tmp/override')
      expect(getDefaultWritePaths()).not.toContain('/var/folders/test/T/')
    },
  )

  it.if(isMacOS)('does not turn TMPDIR into a broad write rule', () => {
    for (const dir of ['/', 'relative', '/tmp/*']) {
      process.env.TMPDIR = dir
      expect(() => getDefaultWritePaths()).toThrow('Invalid sandbox TMPDIR')
    }
  })

  it('omits TMPDIR when skipTmpdir is true', () => {
    process.env.CLAUDE_CODE_TMPDIR = '/tmp/claude-1001'
    const vars = generateProxyEnvVars(
      undefined,
      undefined,
      undefined,
      undefined,
      true,
    )
    expect(vars.some(v => v.startsWith('TMPDIR='))).toBe(false)
    expect(vars).toContain('SANDBOX_RUNTIME=1')
  })
})
