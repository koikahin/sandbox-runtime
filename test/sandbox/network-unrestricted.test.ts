import { afterEach, describe, expect, it } from 'bun:test'
import { once } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { SandboxRuntimeConfigSchema } from '../../src/sandbox/sandbox-config.js'
import { SandboxManager } from '../../src/sandbox/sandbox-manager.js'
import { quote } from '../../src/utils/shell-quote.js'
import { testWithTls } from '../helpers/emitted-connections.js'
import { isLinux, isMacOS } from '../helpers/platform.js'
import { spawnAsync } from '../helpers/spawn.js'

const filesystem = { denyRead: [], allowWrite: [], denyWrite: [] }
const filtered = { allowedDomains: [], deniedDomains: [] }
const unrestricted = { ...filtered, mode: 'unrestricted' as const }
const curl = 'curl --silent --show-error --fail --max-time 3'
const credentials = {
  envVars: [{ name: 'TOKEN', mode: 'mask' as const }],
  allowPlaintextInject: true,
}

it('rejects credential masking in unrestricted settings', () => {
  expect(() =>
    SandboxRuntimeConfigSchema.parse({
      network: unrestricted,
      filesystem,
      credentials,
    }),
  ).toThrow('Credential masking')
})

describe.if(isMacOS || isLinux)('network.mode="unrestricted"', () => {
  afterEach(async () => {
    await SandboxManager.reset()
  })

  it('uses one proxy across mode changes and per-command overrides', async () => {
    const server = createServer((_req, res) => res.end('ok'))
    await once(server.listen(0, '127.0.0.1'), 'listening')
    try {
      const target = `127.0.0.1:${(server.address() as AddressInfo).port}`
      await SandboxManager.initialize({ network: unrestricted, filesystem })
      const proxyPort = SandboxManager.getProxyPort()
      expect(proxyPort).toBeDefined()

      const command = `${curl} --noproxy '*' http://${target}`
      const proxied = await SandboxManager.wrapWithSandbox(
        `${curl} --noproxy '' http://${target}`,
        undefined,
        { network: { ...filtered, mode: 'filtered' } },
      )
      // The empty allowlist causes the proxy to return HTTP 403.
      expect((await spawnAsync(proxied)).status).toBe(22)

      SandboxManager.updateConfig({ network: filtered, filesystem })
      const [direct, blocked] = await Promise.all([
        SandboxManager.wrapWithSandbox(command, undefined, {
          network: unrestricted,
        }),
        SandboxManager.wrapWithSandbox(command),
      ])
      expect(await spawnAsync(direct)).toMatchObject({
        status: 0,
        stdout: 'ok',
      })
      expect((await spawnAsync(blocked)).status).toBe(7)
      expect(SandboxManager.getProxyPort()).toBe(proxyPort)
    } finally {
      server.close()
    }
  }, 15000)

  it.each(isMacOS ? [false, true] : [false])(
    'preserves inherited proxy settings and filesystem denies (default allow: %p)',
    async allowByDefault => {
      const dir = mkdtempSync('/tmp/srt-direct-')
      const denied = join(dir, 'denied')
      const socket = join(dir, 'http.sock')
      const server = createServer((_req, res) => res.end('ok'))
      try {
        writeFileSync(denied, '')
        await once(server.listen(socket), 'listening')
        await SandboxManager.initialize({
          default: allowByDefault ? 'allow' : 'deny',
          network: { ...unrestricted, default: 'deny' },
          filesystem: { ...filesystem, denyWrite: [denied] },
        })
        const wrapped = await SandboxManager.wrapWithSandbox(
          `${quote(['touch', denied])} && exit 42; ` +
            'printf "%s\\n" "$http_proxy" "$HTTPS_PROXY"; ' +
            `${curl} --noproxy '*' --unix-socket ${socket} http://localhost`,
        )
        if (allowByDefault) expect(wrapped).toContain('(allow default)')
        const result = await spawnAsync(wrapped, {
          timeout: 5000,
          env: {
            ...process.env,
            http_proxy: 'http://127.0.0.1:1',
            HTTPS_PROXY: 'http://127.0.0.1:2',
          },
        })
        expect(result).toMatchObject({
          status: 0,
          stdout: 'http://127.0.0.1:1\nhttp://127.0.0.1:2\nok',
        })
      } finally {
        server.close()
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  testWithTls('omits proxy trust settings on direct launches', async () => {
    await SandboxManager.initialize({
      network: { ...filtered, tlsTerminate: {} },
      filesystem,
    })
    const { argv: proxied } = await SandboxManager.wrapWithSandboxArgv('true')
    const { argv: direct } = await SandboxManager.wrapWithSandboxArgv(
      'true',
      undefined,
      { network: unrestricted },
    )
    expect(proxied[2]).toContain('SSL_CERT_FILE')
    expect(direct[2]).not.toMatch(
      /SSL_CERT_FILE|NODE_EXTRA_CA_CERTS|-javaagent:/,
    )
  })

  it('rejects credential masking on direct launches', async () => {
    await SandboxManager.initialize({ network: filtered, filesystem })
    await expect(
      SandboxManager.wrapWithSandbox('true', undefined, {
        network: unrestricted,
        credentials,
      }),
    ).rejects.toThrow('Credential masking')
    SandboxManager.updateConfig({ network: filtered, filesystem, credentials })
    await expect(
      SandboxManager.wrapWithSandbox('true', undefined, {
        network: unrestricted,
      }),
    ).rejects.toThrow('Credential masking')
  })
})
