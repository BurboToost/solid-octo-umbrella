import { describe, expect, it } from 'vitest';
import { ConfigError, loadConfig } from '@/server/config';

const valid = { DATABASE_URL: 'postgresql://u:p@example.neon.tech/db', APP_SECRET: 's'.repeat(32) };

describe('loadConfig', () => {
  it('returns config when both values are valid', () => {
    expect(loadConfig(valid)).toEqual({ databaseUrl: valid.DATABASE_URL, appSecret: valid.APP_SECRET });
  });
  it.each([
    [{ ...valid, DATABASE_URL: undefined }, 'DATABASE_URL'],
    [{ ...valid, DATABASE_URL: 'mysql://u:p@host/db' }, 'DATABASE_URL'],
    [{ ...valid, APP_SECRET: undefined }, 'APP_SECRET'],
    [{ ...valid, APP_SECRET: 'too-short' }, 'APP_SECRET'],
  ])('throws ConfigError naming %s', (env, variable) => {
    const error = (() => { try { loadConfig(env as Record<string, string>); } catch (e) { return e; } })();
    expect(error).toBeInstanceOf(ConfigError);
    expect((error as ConfigError).variable).toBe(variable);
    expect((error as ConfigError).message).toContain(variable);
    expect((error as ConfigError).message).not.toContain(env.APP_SECRET ?? 'too-short');
  });
  it('does not read env at module import', async () => {
    await expect(import('@/server/config')).resolves.toBeDefined();
  });
});
