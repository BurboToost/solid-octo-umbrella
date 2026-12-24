import { expect, it } from 'vitest';
import { GET } from '@/app/api/health/route';

it('GET /api/health returns ok without env or database', async () => {
  const res = await GET();
  expect(res.status).toBe(200);
  await expect(res.json()).resolves.toEqual({ status: 'ok' });
});
