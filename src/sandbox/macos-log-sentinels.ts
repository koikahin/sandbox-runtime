import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { rmSync, writeFileSync } from 'node:fs'

export const sessionSuffix = `_${Math.random().toString(36).slice(2, 11)}_SBX`

export interface EndSentinel {
  path: string
  rule: string
}

// A metadata check on a nonexistent path can return ENOENT without a log.
// Use one private, empty file for the lifetime of the monitored session.
export class MacOSLogSentinels {
  private readonly path = `/private/tmp/srt-log-${randomUUID()}`
  private readonly pending = new Map<string, (seen: boolean) => void>()
  private startup?: Promise<void>
  private stopped = false

  private rule(tag: string): string {
    return `(deny file-read-metadata (literal "${this.path}") (with message "${tag}"))`
  }

  // Called before the user's ignore rules. Late or repeated probes are
  // still synthetic, even if nobody is waiting for them anymore.
  consume(message: string): boolean {
    const tag = message.slice(message.lastIndexOf('\n') + 1)
    if (!tag.startsWith('SRT_START_') && !tag.startsWith('SRT_END_'))
      return false
    this.pending.get(tag)?.(true)
    this.pending.delete(tag)
    return true
  }

  ready(): Promise<void> {
    if (this.stopped) throw new Error('macOS sandbox log monitor stopped')
    if (!this.startup) {
      writeFileSync(this.path, '', { flag: 'wx', mode: 0o600 })
      this.startup = this.start()
    }
    return this.startup
  }

  private async start(): Promise<void> {
    const tag = `SRT_START_${randomUUID()}${sessionSuffix}`
    const profile = `(version 1)(allow default)${this.rule(tag)}`
    let retry: NodeJS.Timeout | undefined
    let deadline: NodeJS.Timeout | undefined
    try {
      const seen = await new Promise<boolean>((resolve, reject) => {
        this.pending.set(tag, resolve)
        const probe = () => {
          const child = spawn(
            '/usr/bin/sandbox-exec',
            ['-p', profile, '/bin/sh', '-pc', 'test -e "$0"', this.path],
            { stdio: 'ignore' },
          )
          child.once('error', reject)
        }
        retry = setInterval(probe, 25)
        deadline = setTimeout(() => resolve(false), 1000)
        probe()
      })
      if (!seen)
        throw new Error('macOS sandbox log monitor did not receive START')
    } finally {
      clearInterval(retry)
      clearTimeout(deadline)
      this.pending.delete(tag)
    }
  }

  // Register before spawn: END can arrive before the caller observes exit.
  // Start the timeout only when the caller has observed exit.
  prepareEnd() {
    if (this.stopped) throw new Error('macOS sandbox log monitor stopped')
    const tag = `SRT_END_${randomUUID()}${sessionSuffix}`
    const received = new Promise<boolean>(resolve =>
      this.pending.set(tag, resolve),
    )
    const cancel = () => {
      this.pending.get(tag)?.(false)
      this.pending.delete(tag)
    }
    const waitForEnd = async () => {
      const timeout = setTimeout(cancel, 750)
      const seen = await received
      clearTimeout(timeout)
      return seen
    }
    return {
      sentinel: { path: this.path, rule: this.rule(tag) },
      waitForEnd,
      cancel,
    }
  }

  stop(): void {
    if (this.stopped) return
    this.stopped = true
    for (const resolve of this.pending.values()) resolve(false)
    this.pending.clear()
    if (this.startup) rmSync(this.path, { force: true })
  }
}
