import { neon } from '@neondatabase/serverless';
import { drizzle } from 'drizzle-orm/neon-http';
import { migrate } from 'drizzle-orm/neon-http/migrator';

function redact(message: string, secret: string): string {
  return message.split(secret).join('[redacted]');
}

async function main(): Promise<void> {
  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl) {
    throw new Error('DATABASE_URL is required to run migrations.');
  }

  try {
    await migrate(drizzle(neon(databaseUrl)), { migrationsFolder: './drizzle' });
  } catch (error) {
    if (error instanceof Error) {
      error.message = redact(error.message, databaseUrl);
    }
    throw error;
  }

  console.log('migrations applied');
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : 'unknown error';
  console.error(`migration failed: ${message}`);
  process.exitCode = 1;
});
