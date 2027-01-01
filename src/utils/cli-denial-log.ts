import { setTimeout } from 'node:timers/promises'
import { SandboxManager } from '../sandbox/sandbox-manager.js'
import { createDenialLog, type DenialLog } from './denial-log.js'

/** Keep log ownership and asynchronous shutdown out of the CLI's command flow. */
export function createCliDenialLog(): {
  start(path?: string): Promise<void>
  exit(code: number): Promise<never>
} {
  let log: DenialLog | undefined
  let exiting: Promise<never> | undefined

  async function finish(code: number): Promise<never> {
    try {
      try {
        if (log) {
          // Give the violation monitors time to deliver the command's tail.
          await setTimeout(process.platform === 'darwin' ? 750 : 25)
          log.close()
          if (log.count > 0) {
            console.error(
              `[Sandbox] Logged ${log.count} denial${log.count === 1 ? '' : 's'} to ${log.path}`,
            )
          }
        }
      } finally {
        await SandboxManager.reset()
      }
    } catch (error) {
      console.error(
        `Error closing sandbox session: ${error instanceof Error ? error.message : String(error)}`,
      )
      code = 1
    }
    process.exit(code)
  }

  return {
    async start(path) {
      log = createDenialLog(
        SandboxManager.getSandboxViolationStore(),
        path,
        logPath => console.error(`[Sandbox] Denial log: ${logPath}`),
      )
      // Give macOS log stream time to install its predicate before spawning.
      if (process.platform === 'darwin') await setTimeout(200)
    },
    exit(code) {
      // An error and an exit event can race; only one shutdown owns the log.
      if (!exiting) {
        process.exitCode = code
        exiting = finish(code)
      }
      return exiting
    },
  }
}
