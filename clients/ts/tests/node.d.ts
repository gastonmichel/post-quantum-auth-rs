// The parts of Node that the tests use. The types of Node are an npm package, and this package
// installs no npm package (API-11).

declare module "node:test" {
  export function test(name: string, run: () => void | Promise<void>): Promise<void>;
}

declare module "node:assert/strict" {
  export function deepEqual(actual: unknown, expected: unknown, message?: string): void;
  export function equal(actual: unknown, expected: unknown, message?: string): void;
  export function notEqual(actual: unknown, expected: unknown, message?: string): void;
  export function throws(run: () => unknown, error?: RegExp): void;
}

declare function setImmediate(run: () => void): void;
