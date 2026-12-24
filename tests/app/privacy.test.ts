import { describe, expect, it } from 'vitest';
import nextConfig from '../../next.config';
import { rootMetadata } from '@/app/metadata';

describe('privacy headers', () => {
  it('sends no-referrer and nosniff on every path', async () => {
    const rules = await nextConfig.headers!();
    expect(rules).toContainEqual(
      expect.objectContaining({
        source: '/(.*)',
        headers: expect.arrayContaining([
          { key: 'Referrer-Policy', value: 'no-referrer' },
          { key: 'X-Content-Type-Options', value: 'nosniff' },
        ]),
      }),
    );
  });

  it('keeps the existing turbopack CSS loader rule', () => {
    expect(nextConfig.turbopack).toMatchObject({
      rules: {
        '*.css': {
          loaders: ['@tailwindcss/turbopack'],
          as: '*.css',
        },
      },
    });
  });
});

describe('root metadata', () => {
  it('opts every page out of indexing and link following', () => {
    expect(rootMetadata.robots).toEqual({ index: false, follow: false });
  });

  it('uses the full brand name and exact copy', () => {
    expect(rootMetadata.title).toBe('Solid Octo Umbrella — verify your website');
    expect(rootMetadata.description).toBe(
      'Prove you own a website before running a safe, authorized security check.',
    );
  });
});
