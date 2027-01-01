import { tmpdir } from 'node:os'
import { getPlatform } from '../../src/utils/platform.js'

const platform = getPlatform()

export const isLinux = platform === 'linux'
export const isMacOS = platform === 'macos'
export const isWindows = platform === 'windows'
export const isSupportedPlatform = isLinux || isMacOS || isWindows

// Tests for denied writes need a fixture outside the default write roots.
// On macOS the host temp directory is itself writable in the sandbox.
export const restrictedFixtureParent = isMacOS ? process.cwd() : tmpdir()
