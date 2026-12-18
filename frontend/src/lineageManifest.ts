export type LineageOperation = 'crop' | 'transcode' | 'blur' | 'redact' | 'compose'

export type TransformationManifest = {
  protocol: 'harpocrates'
  version: number
  parentProofIds: string[]
  operationType: LineageOperation
  parametersDigest: string
  toolIdentity: string
  toolVersion: string
  outputDigest: string
  network: string
  actorAddress: string
}

export type TransformationManifestInput = {
  parentProofIds: string[]
  operationType: LineageOperation
  parametersDigest: string
  toolIdentity: string
  toolVersion: string
  outputDigest: string
  network: string
  actorAddress: string
}

const SUPPORTED_OPERATIONS = new Set<LineageOperation>(['crop', 'transcode', 'blur', 'redact', 'compose'])

export function createTransformationManifest(input: TransformationManifestInput): TransformationManifest {
  if (!SUPPORTED_OPERATIONS.has(input.operationType)) {
    throw new Error('Unsupported lineage operation')
  }

  return {
    protocol: 'harpocrates',
    version: 2,
    parentProofIds: input.parentProofIds,
    operationType: input.operationType,
    parametersDigest: input.parametersDigest,
    toolIdentity: input.toolIdentity,
    toolVersion: input.toolVersion,
    outputDigest: input.outputDigest,
    network: input.network,
    actorAddress: input.actorAddress,
  }
}

/**
 * Recursively sort all keys in an object so that nested fields are preserved
 * during JSON serialization.
 */
function sortKeysRecursive(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeysRecursive)
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const k of Object.keys(value as Record<string, unknown>).sort()) {
      out[k] = sortKeysRecursive((value as Record<string, unknown>)[k])
    }
    return out
  }
  return value
}

export function serializeTransformationManifest(manifest: TransformationManifest): string {
  return JSON.stringify(sortKeysRecursive(manifest))
}
