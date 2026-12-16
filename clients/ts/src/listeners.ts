/** Functions that the client calls with each new value. */
export interface Listeners<Value> {
  /** Adds a function. The result removes it. */
  add(listener: (value: Value) => void): () => void;
  /** Calls each function. A function that throws does not stop the others. */
  call(value: Value): void;
}

export function createListeners<Value>(): Listeners<Value> {
  // Each call of `add` makes its own entry. Thus the same function can be in the set two times.
  const entries = new Set<{ listener: (value: Value) => void }>();
  return {
    add(listener) {
      const entry = { listener };
      entries.add(entry);
      return () => {
        entries.delete(entry);
      };
    },
    call(value) {
      for (const entry of [...entries]) {
        // A function that ran before can remove this one.
        if (entries.has(entry)) {
          try {
            entry.listener(value);
          } catch (error) {
            report(error);
          }
        }
      }
    },
  };
}

/**
 * Gives an error of a function of the application to the browser, as an error with no handler.
 * Node does not have `reportError`. There the error has no effect.
 */
export function report(error: unknown): void {
  globalThis.reportError?.(error);
}
