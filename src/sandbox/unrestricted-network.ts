import { getPlatform } from '../utils/platform.js'
import type {
  CredentialsConfig,
  SandboxRuntimeConfig,
} from './sandbox-config.js'

export function assertSupportedNetworkMode(
  config?: Partial<SandboxRuntimeConfig>,
): void {
  if (config?.network?.mode === 'unrestricted' && getPlatform() === 'windows') {
    throw new Error('network.mode="unrestricted" is not supported on Windows')
  }
}

function hasMaskedCredentials(credentials?: CredentialsConfig): boolean {
  return !!(
    credentials?.envVars?.some(entry => entry.mode === 'mask') ||
    credentials?.files?.some(entry => entry.mode === 'mask')
  )
}

export function isNetworkUnrestricted(
  session: SandboxRuntimeConfig | undefined,
  command?: Partial<SandboxRuntimeConfig>,
): boolean {
  const mode = command?.network?.mode ?? session?.network.mode
  if (mode !== 'unrestricted') return false
  if (!session) {
    throw new Error(
      'Initialize the sandbox before opting out of network filtering.',
    )
  }
  if (
    hasMaskedCredentials(session.credentials) ||
    hasMaskedCredentials(command?.credentials)
  ) {
    throw new Error(
      'Credential masking is incompatible with network.mode="unrestricted"',
    )
  }
  return true
}
