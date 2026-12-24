import { describe, expect, it } from 'vitest';
import { Semaphore } from '@/lib/security/semaphore';

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

describe('Semaphore', () => {
  it('rejects limits that are not positive integers', () => {
    for (const bad of [0, -1, -5, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => new Semaphore(bad)).toThrow(RangeError);
    }
  });

  it('limits concurrent holders, times out waiters, and makes release idempotent', async () => {
    const sem = new Semaphore(2);
    const r1 = await sem.acquire(100);
    const r2 = await sem.acquire(100);
    expect(r1 && r2).toBeTruthy();
    await expect(sem.acquire(20)).resolves.toBeNull();
    r1!();
    r1!();
    const r3 = await sem.acquire(100);
    expect(r3).toBeTypeOf('function');
    r2!();
    r3!();
  });

  it('grants slots to live waiters in FIFO order', async () => {
    const sem = new Semaphore(1);
    const r1 = await sem.acquire(1000);
    expect(r1).toBeTypeOf('function');

    const order: number[] = [];
    const p2 = sem.acquire(1000).then((release) => {
      order.push(2);
      return release;
    });
    const p3 = sem.acquire(1000).then((release) => {
      order.push(3);
      return release;
    });
    let thirdResolved = false;
    const p3Tracked = p3.then((release) => {
      thirdResolved = true;
      return release;
    });

    await Promise.resolve();
    expect(order).toEqual([]);

    r1!();
    const r2 = await p2;
    expect(r2).toBeTypeOf('function');
    expect(order).toEqual([2]);
    await Promise.resolve();
    expect(thirdResolved).toBe(false);

    // No extra capacity was created while the slot was handed over.
    await expect(sem.acquire(10)).resolves.toBeNull();

    r2!();
    const r3 = await p3Tracked;
    expect(r3).toBeTypeOf('function');
    expect(order).toEqual([2, 3]);
    r3!();
  });

  it('removes timed-out waiters so a later release does not revive them or leak a slot', async () => {
    const sem = new Semaphore(1);
    const r1 = await sem.acquire(1000);
    await expect(sem.acquire(15)).resolves.toBeNull();

    r1!();
    // The timed-out waiter must not have consumed the freed slot.
    const r2 = await sem.acquire(0);
    expect(r2).toBeTypeOf('function');
    await expect(sem.acquire(0)).resolves.toBeNull();
    r2!();
    const r3 = await sem.acquire(0);
    expect(r3).toBeTypeOf('function');
    r3!();
  });

  it('skips timed-out waiters and hands the slot to the next live waiter', async () => {
    const sem = new Semaphore(1);
    const r1 = await sem.acquire(1000);
    const first = sem.acquire(10);
    const second = sem.acquire(1000);

    await expect(first).resolves.toBeNull();
    r1!();
    const r2 = await second;
    expect(r2).toBeTypeOf('function');
    await expect(sem.acquire(10)).resolves.toBeNull();
    r2!();
    const r3 = await sem.acquire(0);
    expect(r3).toBeTypeOf('function');
    r3!();
  });

  it('times out immediately for non-positive timeouts when full, but grants free slots', async () => {
    const sem = new Semaphore(1);
    const r1 = await sem.acquire(0);
    expect(r1).toBeTypeOf('function');
    await expect(sem.acquire(0)).resolves.toBeNull();
    await expect(sem.acquire(-5)).resolves.toBeNull();
    r1!();
    const r2 = await sem.acquire(-1);
    expect(r2).toBeTypeOf('function');
    r2!();
  });

  it('does not over-release when a release function is called more than once', async () => {
    const sem = new Semaphore(1);
    const r1 = await sem.acquire(100);
    expect(r1).toBeTypeOf('function');
    r1!();
    r1!();
    r1!();

    const r2 = await sem.acquire(100);
    expect(r2).toBeTypeOf('function');
    // Still limited to one active holder: a second acquire must wait and time out.
    await expect(sem.acquire(10)).resolves.toBeNull();
    r2!();
    const r3 = await sem.acquire(0);
    expect(r3).toBeTypeOf('function');
    r3!();
  });

  it('clears a handed-off waiter timer so the slot remains held past the original timeout', async () => {
    const sem = new Semaphore(1);
    const r1 = await sem.acquire(1000);
    const waiting = sem.acquire(25);
    r1!();
    const r2 = await waiting;
    expect(r2).toBeTypeOf('function');
    await sleep(40);
    // r2 still owns the only slot.
    await expect(sem.acquire(0)).resolves.toBeNull();
    r2!();
    const r3 = await sem.acquire(0);
    expect(r3).toBeTypeOf('function');
    r3!();
  });

  it('supports more than two concurrent holders and queued handoffs', async () => {
    const sem = new Semaphore(2);
    const a = await sem.acquire(100);
    const b = await sem.acquire(100);
    expect(a && b).toBeTruthy();
    const cPromise = sem.acquire(1000);
    const dPromise = sem.acquire(1000);
    a!();
    const c = await cPromise;
    expect(c).toBeTypeOf('function');
    b!();
    const d = await dPromise;
    expect(d).toBeTypeOf('function');
    // Both slots are occupied by c and d.
    await expect(sem.acquire(0)).resolves.toBeNull();
    c!();
    d!();
    const e = await sem.acquire(0);
    expect(e).toBeTypeOf('function');
    e!();
  });
});
