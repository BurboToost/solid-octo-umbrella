export interface AppConfig {
  databaseUrl: string;
  appSecret: string;
}

export class ConfigError extends Error {
  readonly variable: string;

  constructor(variable: string, message: string) {
    super(message);
    this.name = 'ConfigError';
    this.variable = variable;
  }
}

function isPostgresUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return url.protocol === 'postgres:' || url.protocol === 'postgresql:';
  } catch {
    return false;
  }
}

export function loadConfig(env: Record<string, string | undefined> = process.env): AppConfig {
  const databaseUrl = env.DATABASE_URL;
  if (!databaseUrl || !isPostgresUrl(databaseUrl)) {
    throw new ConfigError(
      'DATABASE_URL',
      'DATABASE_URL must be set to a valid postgres:// or postgresql:// URL.',
    );
  }

  const appSecret = env.APP_SECRET;
  if (!appSecret || appSecret.length < 32) {
    throw new ConfigError(
      'APP_SECRET',
      'APP_SECRET must be set and at least 32 characters long.',
    );
  }

  return { databaseUrl, appSecret };
}
