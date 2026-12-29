import { afterEach, describe, expect, it } from 'bun:test'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { SandboxManager } from '../../src/sandbox/sandbox-manager.js'
import type { SandboxRuntimeConfig } from '../../src/sandbox/sandbox-config.js'
import { quote } from '../../src/utils/shell-quote.js'
import { testWithTls } from '../helpers/emitted-connections.js'
import { spawnAsync } from '../helpers/spawn.js'
import { isLinux, isMacOS } from '../helpers/platform.js'

const supported = isMacOS || isLinux

function unrestrictedConfig(): SandboxRuntimeConfig {
  return {
    network: {
      mode: 'unrestricted',
      // Keep the standard settings shape. Unrestricted launches ignore
      // the domain lists and permit Unix sockets.
      allowedDomains: [],
      deniedDomains: [],
      allowAllUnixSockets: false,
    },
    filesystem: {
      denyRead: [],
      allowWrite: [],
      denyWrite: [],
    },
  }
}

describe.if(supported)('network.mode="unrestricted"', () => {
  afterEach(async () => {
    await SandboxManager.reset()
  })

  it('initializes without starting proxy or bridge infrastructure', async () => {
    const config = unrestrictedConfig()
    config.network.tlsTerminate = {
      caCertPath: '/nonexistent/srt-ca.pem',
      caKeyPath: '/nonexistent/srt-ca.key',
    }
    await SandboxManager.initialize(config)

    expect(SandboxManager.getMitmCA()).toBeUndefined()
    expect(SandboxManager.getProxyPort()).toBeUndefined()
    expect(SandboxManager.getSocksProxyPort()).toBeUndefined()
    expect(SandboxManager.getLinuxHttpSocketPath()).toBeUndefined()
    expect(SandboxManager.getLinuxSocksSocketPath()).toBeUndefined()
    expect(SandboxManager.getProxyAuthToken()).toBeUndefined()
    expect(SandboxManager.getNetworkRestrictionConfig()).toEqual({})
  })

  it('returns to filtered networking after reset and initialization', async () => {
    await SandboxManager.initialize(unrestrictedConfig())
    await SandboxManager.reset()

    const filtered = unrestrictedConfig()
    delete filtered.network.mode
    await SandboxManager.initialize(filtered)
    expect(SandboxManager.getProxyPort()).toBeDefined()
    expect(SandboxManager.getNetworkRestrictionConfig()).toEqual({
      allowedHosts: [],
    })
    const wrapped = await SandboxManager.wrapWithSandbox('true')
    expect(wrapped).toContain('HTTP_PROXY')

    await SandboxManager.reset()
    await SandboxManager.initialize(unrestrictedConfig())
    expect(SandboxManager.getProxyPort()).toBeUndefined()
    expect(await SandboxManager.wrapWithSandbox('true')).not.toContain(
      'HTTP_PROXY',
    )
  })

  it('keeps filtered and direct launches independent in the same session', async () => {
    const config = unrestrictedConfig()
    config.network.mode = 'filtered'
    const upstream = createServer((_req, res) => res.end('direct-ok'))
    await new Promise<void>(resolve => upstream.listen(0, '127.0.0.1', resolve))
    const dir = mkdtempSync(join(tmpdir(), 'srt-direct-'))
    const denied = join(dir, 'denied')
    try {
      const port = (upstream.address() as AddressInfo).port
      const target = `127.0.0.1:${port}`
      config.network.allowedDomains = [target]
      await SandboxManager.initialize(config)
      const proxyPort = SandboxManager.getProxyPort()
      expect(proxyPort).toBeDefined()
      const curl = 'curl --silent --show-error --fail --max-time 3'
      const command = `${curl} --noproxy '*' http://${target}`
      const [direct, filtered] = await Promise.all([
        SandboxManager.wrapWithSandbox(
          `${quote(['touch', denied])} && exit 42; ${command}`,
          undefined,
          {
            network: unrestrictedConfig().network,
          },
        ),
        SandboxManager.wrapWithSandbox(command),
      ])
      expect(direct).not.toMatch(
        /(?:http_proxy|https_proxy|all_proxy|no_proxy|node_use_env_proxy)=|-javaagent:[^\n]*srt-proxy-agent\.jar/i,
      )
      expect(direct).not.toContain('--unshare-net')
      expect(direct).not.toContain('apply-seccomp')
      if (isMacOS) expect(direct).toContain('com.apple.trustd.agent')
      expect(filtered).toContain('HTTP_PROXY')
      const [allowed, blocked] = await Promise.all(
        [direct, filtered].map(cmd => spawnAsync(cmd, { timeout: 5000 })),
      )
      expect(allowed.status).toBe(0)
      expect(allowed.stdout).toBe('direct-ok')
      expect(existsSync(denied)).toBe(false)
      expect(blocked.status).toBe(7) // curl could not connect
      expect(blocked.signal).toBeNull()
      expect(SandboxManager.getProxyPort()).toBe(proxyPort)
      const throughProxy = await SandboxManager.wrapWithSandbox(
        `${curl} --noproxy '' http://${target}`,
      )
      expect(await spawnAsync(throughProxy, { timeout: 5000 })).toMatchObject({
        status: 0,
        stdout: 'direct-ok',
      })
    } finally {
      await new Promise<void>(resolve => upstream.close(() => resolve()))
      rmSync(dir, { recursive: true, force: true })
    }
  }, 15000)

  testWithTls(
    'omits SRT TLS trust settings for an unrestricted argv launch',
    async () => {
      const config = unrestrictedConfig()
      config.network.mode = 'filtered'
      config.network.tlsTerminate = {}
      await SandboxManager.initialize(config)
      const { argv: filtered } =
        await SandboxManager.wrapWithSandboxArgv('true')
      const { argv: direct } = await SandboxManager.wrapWithSandboxArgv(
        'true',
        undefined,
        { network: unrestrictedConfig().network },
      )
      expect(filtered[2]).toContain('SSL_CERT_FILE')
      expect(filtered[2]).toContain('NODE_EXTRA_CA_CERTS')
      expect(direct[2]).not.toMatch(/SSL_CERT_FILE|NODE_EXTRA_CA_CERTS/)
    },
  )

  it('rejects a direct launch with session or per-command credential masking', async () => {
    const config = unrestrictedConfig()
    config.network.mode = 'filtered'
    const credentials = {
      envVars: [{ name: 'TOKEN', mode: 'mask' as const }],
      allowPlaintextInject: true,
    }
    const network = unrestrictedConfig().network
    await SandboxManager.initialize(config)
    await expect(
      SandboxManager.wrapWithSandbox('true', undefined, {
        network,
        credentials,
      }),
    ).rejects.toThrow('Credential masking')
    await SandboxManager.reset()
    await SandboxManager.initialize({ ...config, credentials })
    await expect(
      SandboxManager.wrapWithSandbox('true', undefined, { network }),
    ).rejects.toThrow('Credential masking')
  })

  it.each(isMacOS ? [false, true] : [false])(
    'reaches the host network with filesystem denies in force (default allow: %p)',
    async allowByDefault => {
      const dir = mkdtempSync(join(tmpdir(), 'srt-direct-'))
      const denied = join(dir, 'denied')
      const upstream = createServer((_req, res) => res.end('direct-network-ok'))
      await new Promise<void>(resolve =>
        upstream.listen(0, '127.0.0.1', resolve),
      )

      try {
        const config = unrestrictedConfig()
        config.filesystem.denyWrite = [denied]
        if (allowByDefault) {
          config.default = 'allow'
          config.network.default = 'deny'
        }
        await SandboxManager.initialize(config)
        const port = (upstream.address() as AddressInfo).port
        const wrapped = await SandboxManager.wrapWithSandbox(
          `${quote(['touch', denied])} && exit 42; ` +
            'printf "%s\\n" "$NODE_USE_ENV_PROXY"; ' +
            `curl --silent --show-error --fail --noproxy '*' http://127.0.0.1:${port}`,
        )
        const result = await spawnAsync(wrapped, {
          timeout: 5000,
          env: { ...process.env, NODE_USE_ENV_PROXY: '0' },
        })

        expect(result.status).toBe(0)
        expect(result.stdout).toBe('0\ndirect-network-ok')
        expect(existsSync(denied)).toBe(false)
      } finally {
        await new Promise<void>(resolve => upstream.close(() => resolve()))
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  it('rejects changing enforcement per call when the session has no proxy', async () => {
    await SandboxManager.initialize(unrestrictedConfig())

    await expect(
      SandboxManager.wrapWithSandbox('true', undefined, {
        network: {
          mode: 'filtered',
          allowedDomains: [],
          deniedDomains: [],
        },
      }),
    ).rejects.toThrow('session-wide')
  })

  it.each(isMacOS ? [false, true] : [false])(
    'reaches host Unix sockets (default allow: %p)',
    async allowByDefault => {
      const dir = mkdtempSync('/tmp/srt-direct-')
      const socket = join(dir, 'http.sock')
      const upstream = createServer((_req, res) => res.end('direct-socket-ok'))
      await new Promise<void>(resolve => upstream.listen(socket, resolve))
      try {
        const config = unrestrictedConfig()
        if (allowByDefault) {
          config.default = 'allow'
          config.network.default = 'deny'
        }
        await SandboxManager.initialize(config)
        const wrapped = await SandboxManager.wrapWithSandbox(
          `curl --silent --show-error --fail --noproxy '*' --unix-socket ${socket} http://localhost`,
        )
        const result = await spawnAsync(wrapped, {
          shell: true,
          timeout: 5000,
        })
        expect(result.status).toBe(0)
        expect(result.stdout).toBe('direct-socket-ok')
      } finally {
        await new Promise<void>(resolve => upstream.close(() => resolve()))
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  it('requires reinitialization when updateConfig changes mode', async () => {
    const initial = unrestrictedConfig()
    await SandboxManager.initialize(initial)

    expect(() =>
      SandboxManager.updateConfig({
        ...initial,
        network: { ...initial.network, mode: 'filtered' },
      }),
    ).toThrow('session-wide')
  })
})
