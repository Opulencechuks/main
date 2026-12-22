/** Formatting helpers shared by CLI commands and their tests. */

export type HashOutputFormat = 'text' | 'json'

/** Raised for an unsupported `--output` value; the CLI maps it to exit code 2. */
export class HashOutputError extends Error {
  readonly exitCode = 2

  constructor(message: string) {
    super(message)
    this.name = 'HashOutputError'
  }
}

export function isHashOutputFormat(value: string): value is HashOutputFormat {
  return value === 'text' || value === 'json'
}

/**
 * Render the `hash` command result. Text output is the bare hex digest; JSON
 * output is `{ algorithm, digest, bytes }` and never includes the input path.
 */
export function resolveHashOutput(
  algorithm: string,
  bytes: number,
  digest: string,
  format: string,
): string {
  if (!isHashOutputFormat(format)) {
    throw new HashOutputError('invalid --output value: expected "text" or "json"')
  }
  if (format === 'json') {
    return JSON.stringify({ algorithm, digest, bytes }, null, 2)
  }
  return digest
}
