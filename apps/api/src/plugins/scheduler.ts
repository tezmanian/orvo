/** Opaque timer handle; real timers and test fakes both fit. */
export type TimerHandle = unknown;

/**
 * Timer source for everything in the plugin host. Production uses real
 * timers, tests a fake that is advanced by hand, so no test waits for time.
 */
export interface Scheduler {
  setTimeout(fn: () => void, ms: number): TimerHandle;
  clearTimeout(handle: TimerHandle): void;
}

export const SCHEDULER = Symbol('PLUGIN_SCHEDULER');

/** Real timers; they never keep the process alive on their own. */
export const systemScheduler: Scheduler = {
  setTimeout: (fn, ms) => {
    const timer = setTimeout(fn, ms);
    timer.unref();
    return timer;
  },
  clearTimeout: (handle) => clearTimeout(handle as NodeJS.Timeout),
};
