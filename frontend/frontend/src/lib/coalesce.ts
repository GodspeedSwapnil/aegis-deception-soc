/** Merge bursts of triggers: one run at a time, and at least `gapMs` between runs. */
export function coalesce(run: () => Promise<void>, gapMs: number) {
  let busy = false;
  let pending = false;
  let timer: ReturnType<typeof setTimeout> | undefined;

  async function start() {
    busy = true;
    pending = false;
    try {
      await run();
    } finally {
      timer = setTimeout(() => {
        busy = false;
        if (pending) void start();
      }, gapMs);
    }
  }

  return {
    trigger() {
      if (busy) pending = true;
      else void start();
    },
    /** Drop a waiting run. */
    cancel() {
      pending = false;
      clearTimeout(timer);
      busy = false;
    },
  };
}
