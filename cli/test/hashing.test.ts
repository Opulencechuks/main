import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest'
import { mkdtempSync, writeFileSync, rmdirSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import {
  sha256,
  canonicalHash,
  canonicalJson,
  NonFiniteNumberError,
  asHex32,
  asHexBytes,
  bytesToHex,
  hexToBytes,
} from '../src/hashing.js'
import { resolveHashOutput } from '../src/cli-helpers.js'

describe('sha256', () => {
  it('produces a 64-character hex string', () => {
    const result = sha256('hello world')
    expect(result).toHaveLength(64)
    expect(/^[0-9a-f]{64}$/.test(result)).toBe(true)
  })

  it('is deterministic', () => {
    expect(sha256('test')).toBe(sha256('test'))
  })

  it('produces different hashes for different inputs', () => {
    expect(sha256('a')).not.toBe(sha256('b'))
  })

  it('handles Uint8Array input', () => {
    const result = sha256(new Uint8Array([1, 2, 3]))
    expect(result).toHaveLength(64)
  })
})

describe('canonicalHash', () => {
  it('produces same hash for objects with differently-ordered keys', () => {
    const a = { b: 1, a: 2 }
    const b = { a: 2, b: 1 }
    expect(canonicalHash(a)).toBe(canonicalHash(b))
  })

  it('produces a 64-char hex string', () => {
    const result = canonicalHash({ foo: 'bar' })
    expect(result).toHaveLength(64)
  })

  it('includes nested object keys in the digest', () => {
    const a = { top: { nested: 1 } }
    const b = { top: { nested: 2 } }
    expect(canonicalHash(a)).not.toBe(canonicalHash(b))
  })

  it('sorts nested object keys recursively', () => {
    const a = { outer: { b: 1, a: 2 } }
    const b = { outer: { a: 2, b: 1 } }
    expect(canonicalHash(a)).toBe(canonicalHash(b))
  })

  it('preserves array order while sorting object keys inside arrays', () => {
    const a = { items: [{ b: 1, a: 2 }, { d: 4, c: 3 }] }
    const b = { items: [{ a: 2, b: 1 }, { c: 3, d: 4 }] }
    expect(canonicalHash(a)).toBe(canonicalHash(b))
  })

  it('distinguishes arrays with different orderings', () => {
    const a = { items: [1, 2] }
    const b = { items: [2, 1] }
    expect(canonicalHash(a)).not.toBe(canonicalHash(b))
  })

  it('matches a fixed vector computed with Python json.dumps', () => {
    // Python:
    //   import hashlib, json
    //   v = {"b": 2, "a": {"d": 4, "c": [3, {"f": 6, "e": 5}]}}
    //   canonical = json.dumps(v, sort_keys=True, separators=(',', ':'))
    //   hashlib.sha256(canonical.encode()).hexdigest()
    const value = { b: 2, a: { d: 4, c: [3, { f: 6, e: 5 }] } }
    expect(canonicalHash(value)).toBe(
      '17b797a3863ef78720bc11a2c6afe5b166c355997f20393d84db83e812c52b3a',
    )
  })
})

describe('asHex32', () => {
  it('accepts valid 64-char hex', () => {
    const valid = 'a'.repeat(64)
    expect(asHex32(valid)).toBe(valid.toLowerCase())
  })

  it('lowercases mixed-case input', () => {
    expect(asHex32('A'.repeat(64))).toBe('a'.repeat(64))
  })

  it('throws on short input', () => {
    expect(() => asHex32('abc')).toThrow('must be a 32-byte hex string')
  })

  it('throws on invalid chars', () => {
    expect(() => asHex32('g'.concat('&'.repeat(63)))).toThrow('must be a 32-byte hex string')
  })
})

describe('asHexBytes', () => {
  it('accepts valid even-length hex', () => {
    expect(asHexBytes('abcd')).toBe('abcd')
  })

  it('accepts empty input', () => {
    expect(asHexBytes('')).toBe('')
  })

  it('accepts long even-length input', () => {
    const long = 'ab'.repeat(128)
    expect(asHexBytes(long)).toBe('ab'.repeat(128))
  })

  it('lowercases mixed-case input', () => {
    expect(asHexBytes('ABCDEF')).toBe('abcdef')
  })

  it('throws on odd-length input', () => {
    expect(() => asHexBytes('abc')).toThrow('even-length')
  })

  it('throws on non-hex input', () => {
    expect(() => asHexBytes('zz')).toThrow('even-length')
  })
})

describe('bytesToHex', () => {
  it('converts a Uint8Array to hex', () => {
    const bytes = new Uint8Array([0xab, 0xcd, 0xef])
    expect(bytesToHex(bytes)).toBe('abcdef')
  })

  it('returns empty string for empty array', () => {
    expect(bytesToHex(new Uint8Array([]))).toBe('')
  })
})

describe('hexToBytes', () => {
  it('converts hex to Uint8Array', () => {
    const result = hexToBytes('abcdef')
    expect(result).toEqual(new Uint8Array([0xab, 0xcd, 0xef]))
  })

  it('round-trips with bytesToHex', () => {
    const original = new Uint8Array([0x11, 0x22, 0x33, 0xff])
    expect(hexToBytes(bytesToHex(original))).toEqual(original)
  })

  it('throws on odd-length input', () => {
    expect(() => hexToBytes('abc')).toThrow('even-length')
  })

  it('throws on non-hex input', () => {
    expect(() => hexToBytes('zz')).toThrow('even-length')
  })

  it('accepts uppercase hex', () => {
    expect(hexToBytes('ABCDEF')).toEqual(new Uint8Array([0xab, 0xcd, 0xef]))
  })

  it('returns empty array for empty string', () => {
    expect(hexToBytes('')).toEqual(new Uint8Array([]))
  })

  it('converts long hex input', () => {
    const hex = '01'.repeat(100)
    const result = hexToBytes(hex)
    expect(result).toHaveLength(100)
    expect(result[0]).toBe(1)
    expect(result[99]).toBe(1)
  })
})

describe('hash command output', () => {
  let tmpDir: string
  let fixturePath: string
  const fixtureContent = 'hello world\n'

  beforeAll(() => {
    tmpDir = mkdtempSync('harpocrates-hash-test-')
    fixturePath = join(tmpDir, 'fixture.txt')
    writeFileSync(fixturePath, fixtureContent)
  })

  afterAll(() => {
    rmdirSync(tmpDir, { recursive: true, force: true })
  })

  it('renders text output as the bare hex digest', () => {
    const digest = sha256(fixtureContent)
    const out = resolveHashOutput('sha256', fixtureContent.length, digest, 'text')
    expect(out).toBe(digest)
  })

  it('renders json output with the documented shape', () => {
    const digest = sha256(fixtureContent)
    const out = resolveHashOutput('sha256', fixtureContent.length, digest, 'json')
    const parsed = JSON.parse(out)
    expect(parsed).toEqual({
      algorithm: 'sha256',
      digest,
      bytes: fixtureContent.length,
    })
    expect(parsed).not.toHaveProperty('path')
    expect(out).not.toContain(fixturePath)
  })

  it('rejects invalid output values with exit code 2', () => {
    const digest = sha256(fixtureContent)
    expect(() =>
      resolveHashOutput('sha256', fixtureContent.length, digest, 'yaml')
    ).toThrow()
    try {
      resolveHashOutput('sha256', fixtureContent.length, digest, 'yaml')
    } catch (err) {
      expect((err as { exitCode?: number }).exitCode).toBe(2)
    }
  })
})

describe('canonicalHash JSON parity (#1774)', () => {
  it('throws a typed NonFiniteNumberError for NaN and Infinity at any depth', () => {
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expect(() => canonicalHash({ a: bad })).toThrow(NonFiniteNumberError)
      expect(() => canonicalHash({ nested: { list: [1, bad] } })).toThrow(NonFiniteNumberError)
    }
  })

  it('omits undefined members and encodes undefined array items as null, like JSON', () => {
    expect(canonicalJson({ b: undefined, a: 1 })).toBe('{"a":1}')
    expect(canonicalJson({ list: [1, undefined] })).toBe(JSON.stringify({ list: [1, null] }))
    expect(canonicalHash({ a: 1, b: undefined })).toBe(canonicalHash({ a: 1 }))
  })

  it('matches the backend canonical_metadata_hash digest', () => {
    // backend/envelope.py: canonical_metadata_hash({"title": "clip", "tags": ["b", "a"], "nested": {"z": 1, "a": None}})
    expect(canonicalHash({ title: 'clip', tags: ['b', 'a'], nested: { z: 1, a: null } })).toBe(
      '6b0276326d038efe141a552c1327516220703a4c383feabdde911bca0bc6a9e4',
    )
  })
})
