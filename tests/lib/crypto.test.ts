import { describe, expect, it } from 'vitest';
import {
  constantTimeEqual,
  hmacSha256,
  randomToken,
  sha256Hex,
} from '@/lib/security/crypto';

describe('sha256Hex', () => {
  it('hashes abc to the known SHA-256 hex digest', () => {
    expect(sha256Hex('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });

  it('hashes the empty string to the known SHA-256 hex digest', () => {
    expect(sha256Hex('')).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
  });
});

describe('hmacSha256', () => {
  it('is deterministic and matches the known hex digest', () => {
    const first = hmacSha256('key', 'value', 'hex');
    expect(first).toBe('90fbfcf15e74a36b89dbdb2a721d9aecffdfdddc5c83e27f7592594f71932481');
    expect(hmacSha256('key', 'value', 'hex')).toBe(first);
    expect(first).toMatch(/^[0-9a-f]{64}$/);
  });

  it('differs when the key changes', () => {
    expect(hmacSha256('key', 'value', 'hex')).not.toBe(
      hmacSha256('other-key', 'value', 'hex'),
    );
  });

  it('differs when the value changes', () => {
    expect(hmacSha256('key', 'value', 'hex')).not.toBe(
      hmacSha256('key', 'other-value', 'hex'),
    );
  });

  it('supports base64url output', () => {
    expect(hmacSha256('key', 'value', 'base64url')).toBe(
      'kPv88V50o2uJ29sqch2a7P_f3dxcg-J_dZJZT3GTJIE',
    );
  });
});

describe('randomToken', () => {
  it('returns 32 random bytes encoded as base64url by default', () => {
    const token = randomToken();
    expect(token).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(Buffer.from(token, 'base64url')).toHaveLength(32);
  });

  it('supports a custom byte count', () => {
    const token = randomToken(16);
    expect(token).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(Buffer.from(token, 'base64url')).toHaveLength(16);
  });

  it('returns distinct tokens', () => {
    expect(randomToken()).not.toBe(randomToken());
  });
});

describe('constantTimeEqual', () => {
  it('returns true for equal strings', () => {
    expect(constantTimeEqual('a', 'a')).toBe(true);
    expect(constantTimeEqual('same-secret-value', 'same-secret-value')).toBe(true);
  });

  it('returns false for different lengths', () => {
    expect(constantTimeEqual('a', 'ab')).toBe(false);
  });

  it('returns false for equal-length different strings', () => {
    expect(constantTimeEqual('a', 'b')).toBe(false);
  });
});
