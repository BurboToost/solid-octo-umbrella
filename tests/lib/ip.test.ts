import { describe, expect, it } from 'vitest';
import { isPublicAddress } from '@/lib/security/ip';

const publicAddresses = [
  '93.184.216.34',
  '8.8.8.8',
  '2606:2800:220:1:248:1893:25c8:1946',
  '[2606:4700:4700::1111]',
];

const blockedAddresses = [
  '127.0.0.1',
  '10.0.0.1',
  '172.16.0.1',
  '192.168.1.1',
  '169.254.169.254',
  '100.64.0.1',
  '0.0.0.0',
  '224.0.0.1',
  '255.255.255.255',
  '::1',
  'fc00::1',
  'fd00:ec2::254',
  'fe80::1',
  '::ffff:127.0.0.1',
  '::ffff:10.0.0.1',
  'not-an-ip',
  '',
];

describe('isPublicAddress', () => {
  it.each(publicAddresses)('accepts public address %s', (address) => {
    expect(isPublicAddress(address)).toBe(true);
  });

  it.each(blockedAddresses)('rejects non-public address %s', (address) => {
    expect(isPublicAddress(address)).toBe(false);
  });

  it('unwraps public IPv4-mapped IPv6 addresses', () => {
    expect(isPublicAddress('::ffff:8.8.8.8')).toBe(true);
    expect(isPublicAddress('[::ffff:8.8.8.8]')).toBe(true);
  });

  it('rejects bracketed loopback and malformed brackets', () => {
    expect(isPublicAddress('[::1]')).toBe(false);
    expect(isPublicAddress('[]')).toBe(false);
    expect(isPublicAddress('[not-an-ip]')).toBe(false);
  });

  it('rejects additional IPv6 and mapped special ranges', () => {
    expect(isPublicAddress('::')).toBe(false);
    expect(isPublicAddress('ff02::1')).toBe(false);
    expect(isPublicAddress('::ffff:192.168.1.1')).toBe(false);
  });
});
