export type SemaphoreRelease = () => void;

interface Waiter {
  resolve: (release: SemaphoreRelease | null) => void;
  timer: ReturnType<typeof setTimeout> | null;
}

export class Semaphore {
  private readonly limit: number;
  private active = 0;
  private readonly waiters: Waiter[] = [];

  constructor(limit: number) {
    if (!Number.isInteger(limit) || limit < 1) {
      throw new RangeError('Semaphore limit must be a positive integer.');
    }
    this.limit = limit;
  }

  acquire(timeoutMs: number): Promise<SemaphoreRelease | null> {
    if (this.active < this.limit) {
      this.active += 1;
      return Promise.resolve(this.createRelease());
    }
    if (!(timeoutMs > 0)) {
      return Promise.resolve(null);
    }
    return new Promise<SemaphoreRelease | null>((resolve) => {
      const waiter: Waiter = { resolve, timer: null };
      waiter.timer = setTimeout(() => {
        const index = this.waiters.indexOf(waiter);
        if (index === -1) {
          return;
        }
        this.waiters.splice(index, 1);
        waiter.timer = null;
        waiter.resolve(null);
      }, timeoutMs);
      this.waiters.push(waiter);
    });
  }

  private createRelease(): SemaphoreRelease {
    let released = false;
    return () => {
      if (released) {
        return;
      }
      released = true;
      const next = this.takeNextWaiter();
      if (next) {
        this.clearTimer(next);
        next.resolve(this.createRelease());
      } else {
        this.active -= 1;
      }
    };
  }

  private takeNextWaiter(): Waiter | undefined {
    while (this.waiters.length > 0) {
      const waiter = this.waiters.shift();
      if (waiter && waiter.timer !== null) {
        return waiter;
      }
    }
    return undefined;
  }

  private clearTimer(waiter: Waiter): void {
    if (waiter.timer !== null) {
      clearTimeout(waiter.timer);
      waiter.timer = null;
    }
  }
}
