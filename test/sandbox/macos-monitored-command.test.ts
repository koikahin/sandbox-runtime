import { describe, expect, it } from 'bun:test'
import { rejects } from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { SandboxManager as srt } from '../../src/sandbox/sandbox-manager.js'
import { MacOSLogSentinels } from '../../src/sandbox/macos-log-sentinels.js'
import { isMacOS } from '../helpers/platform.js'

describe.if(isMacOS)('monitored macOS commands', () => {
  it('attributes concurrent launches, preserves exit and exec, and hides probes', async () => {
    const blocked = '/private/etc/hosts'
    const store = srt.getSandboxViolationStore()
    store.clear()
    try {
      await srt.initialize(
        {
          network: {
            mode: 'unrestricted',
            allowedDomains: [],
            deniedDomains: [],
          },
          filesystem: { denyRead: [blocked], allowWrite: [], denyWrite: [] },
        },
        undefined,
        true,
      )

      const command = `/bin/cat ${blocked}; exit 37`
      const runs = await Promise.all([
        srt.wrapWithSandboxMonitored(command),
        srt.wrapWithSandboxMonitored(command),
        srt.wrapWithSandboxMonitored(
          `exec /bin/cat ${blocked}`,
          undefined,
          undefined,
          undefined,
          { commandId: 'explicit' },
        ),
      ])
      expect(runs[0].commandId).toMatch(/^[\w-]{22}$/)
      expect(runs[1].commandId).not.toBe(runs[0].commandId)
      expect(runs[2].commandId).toBe('explicit')
      await Promise.all(
        runs.map(async (run, i) => {
          const child = spawn('/bin/sh', ['-c', run.wrappedCommand], {
            stdio: 'ignore',
          })
          const [status] = await once(child, 'exit')
          expect(status).toBe(i === 2 ? 1 : 37)
          expect(await run.waitForEnd()).toBe(true)
          const violations = store.getViolationsForCommand(run.commandId)
          expect(violations.filter(v => v.line.includes(blocked))).toHaveLength(
            1,
          )
        }),
      )
      expect(
        store
          .getViolations()
          .some(v => v.line.includes('/private/tmp/srt-log-')),
      ).toBe(false)
    } finally {
      await srt.reset()
      store.clear()
    }
  })

  it('rejects startup when the stream never reports START', async () => {
    const monitor = new MacOSLogSentinels()
    try {
      await rejects(monitor.ready(), /START/)
    } finally {
      monitor.stop()
    }
  })
})
