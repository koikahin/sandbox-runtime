import { describe, expect, it, spyOn } from 'bun:test'
import * as childProcess from 'node:child_process'
import { EventEmitter } from 'node:events'
import { PassThrough } from 'node:stream'
import {
  startMacOSSandboxLogMonitor,
  type SandboxViolationEvent,
} from '../../src/sandbox/macos-sandbox-utils.js'
import { MacOSLogSentinels } from '../../src/sandbox/macos-log-sentinels.js'
import { encodeSandboxedCommand } from '../../src/sandbox/sandbox-utils.js'

const prefix = 'cat(42) deny(1) file-read-data '

function replay(
  run: (
    stdout: PassThrough,
    record: (id: string, path: string) => string,
    events: SandboxViolationEvent[],
  ) => void,
  resolveCommandText: (key: string) => string = key => `command ${key}`,
  sentinels?: MacOSLogSentinels,
) {
  const stdout = new PassThrough()
  const child = Object.assign(new EventEmitter(), {
    stdout,
  }) as unknown as childProcess.ChildProcess
  const spawn = spyOn(childProcess, 'spawn').mockReturnValue(child)
  const events: SandboxViolationEvent[] = []
  try {
    startMacOSSandboxLogMonitor(
      event => events.push(event),
      { 'command A': ['/ignored'] },
      resolveCommandText,
      sentinels,
    )
    const args = spawn.mock.calls[0][1] as string[]
    expect(args.slice(-2)).toEqual(['--style', 'ndjson'])
    const suffix =
      args[args.indexOf('--predicate') + 1].match(/ENDSWITH "(.+)"/)![1]
    run(
      stdout,
      (id, path) => {
        const tag = `CMD64_${encodeSandboxedCommand(id)}_END_${suffix}`
        return (
          JSON.stringify({
            eventMessage: `Sandbox: ${prefix}${path}\n${tag}`,
          }) + '\n'
        )
      },
      events,
    )
  } finally {
    stdout.end()
    spawn.mockRestore()
  }
}

describe('macOS sandbox log monitor', () => {
  it('preserves multiline paths, UTF-8 and IDs at every byte split', () => {
    replay((stdout, record, events) => {
      const path = '/tmp/📁\nCMD64_Qg==_END_fake\nfile'
      const a = Buffer.from(record('A', path))
      const b = Buffer.from(record('B', '/other'))
      for (let split = 1; split < a.length; split++) {
        stdout.write(a.subarray(0, split))
        stdout.write(Buffer.concat([a.subarray(split), b]))
        expect(events).toEqual([
          {
            line: prefix + path,
            command: 'command A',
            encodedCommand: 'QQ==',
            timestamp: expect.any(Date),
          },
          {
            line: prefix + '/other',
            command: 'command B',
            encodedCommand: 'Qg==',
            timestamp: expect.any(Date),
          },
        ])
        events.length = 0
      }
    })
  })

  it('fails immediately on malformed NDJSON', () => {
    replay((stdout, record, events) => {
      expect(() =>
        stdout.write('{"eventMessage":\n' + record('B', '/later')),
      ).toThrow(SyntaxError)
      expect(events).toHaveLength(0)
    })
  })

  it('propagates command lookup failures instead of losing attribution', () => {
    const failure = new Error('command lookup failed')
    replay(
      (stdout, record, events) => {
        expect(() => stdout.write(record('A', '/first'))).toThrow(failure)
        expect(events).toHaveLength(0)
      },
      () => {
        throw failure
      },
    )
  })

  it('consumes an early END in the same chunk as interleaved denials', async () => {
    const sentinels = new MacOSLogSentinels()
    const end = sentinels.prepareEnd()
    const other = sentinels.prepareEnd()
    const tag = end.sentinel.rule.match(/with message "(.+)"/)![1]
    const eventMessage = `Sandbox: sh(42) deny(1) file-read-metadata ${end.sentinel.path}\n${tag}`
    replay(
      (stdout, record, events) => {
        stdout.write(
          [
            'Filtering the log data using "composedMessage ENDSWITH[cd] ..."\n',
            record('A', '/first'),
            '{"eventMessage":"unrelated log event"}\n',
            record('A', '/ignored'),
            record('B', '/ignored'),
            record('A', '/last'),
            JSON.stringify({ eventMessage }) + '\n',
            '{"finished":true}\n',
          ].join(''),
        )
        expect(events.map(e => [e.command, e.line])).toEqual([
          ['command A', prefix + '/first'],
          ['command B', prefix + '/ignored'],
          ['command A', prefix + '/last'],
        ])
      },
      undefined,
      sentinels,
    )
    expect(await end.waitForEnd()).toBe(true)
    expect(await other.waitForEnd()).toBe(false)
  })
})
