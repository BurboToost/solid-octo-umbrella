import ipaddr from 'ipaddr.js';

function stripBrackets(address: string): string {
  if (address.startsWith('[') && address.endsWith(']')) {
    return address.slice(1, -1);
  }
  return address;
}

export function isPublicAddress(address: string): boolean {
  if (typeof address !== 'string' || address.length === 0) {
    return false;
  }

  let parsed: ipaddr.IPv4 | ipaddr.IPv6;
  try {
    parsed = ipaddr.parse(stripBrackets(address));
  } catch {
    return false;
  }

  if (parsed instanceof ipaddr.IPv6 && parsed.isIPv4MappedAddress()) {
    parsed = parsed.toIPv4Address();
  }

  return parsed.range() === 'unicast';
}
