/**
 * Error handling helpers
 * ======================
 *
 * Replacement for the ~124 silent `try { ... } catch { /* skip *\/ }`
 * blocks scattered across the codebase. Errors are no longer invisible:
 * they surface under `--verbose` (or when the debug flag `PRAXIS_DEBUG` is active).
 */

import * as output from '../utils/output.js';

const DEBUG = process.env.PRAXIS_DEBUG === '1' || process.env.PRAXIS_DEBUG === 'true'; // praxis-ignore DEBUG_MODE_PRODUCTION — env-controlled debug gate, not production debug mode

/**
 * Run `fn`, return its result, and on throw return `fallback` instead.
 * Optionally logs the error under verbose/debug mode so it stops being
 * invisible.
 *
 *   const config = safeCatch(() => JSON.parse(raw), {}, { ctx: 'config' });
 */
/**
 * Log a swallowed error from a catch arm (CODE-07). Use where the try block
 * cannot be restructured into safeCatch (loops with continue/break, or
 * multi-statement blocks): `catch (err) { logSwallowed(err, 'ctx'); }`.
 * Silent unless PRAXIS_DEBUG or options.verbose — operational failures
 * stay invisible in normal output but discoverable under debug.
 */
export function logSwallowed(err, ctx = 'unknown', options = {}) {
  if (DEBUG || options.verbose) {
    let message;
    try { message = toError(err).message; } catch { message = String(err); }
    output.warning(`[${ctx}] swallowed: ${message}`);
  }
}

export function safeCatch(fn, fallback, options = {}) {
  const { ctx = 'unknown', verbose = false } = options;
  try {
    return fn();
  } catch (err) {
    logSwallowed(err, ctx, { verbose });
    return fallback;
  }
}

/**
 * Async variant.
 */
export async function safeCatchAsync(fn, fallback, options = {}) {
  const { ctx = 'unknown', verbose = false } = options;
  try {
    return await fn();
  } catch (err) {
    logSwallowed(err, ctx, { verbose });
    return fallback;
  }
}

/**
 * Convert any value into an Error so callers can rely on `.message` and
 * `.stack`. Useful at boundaries (catch arms with `catch (e)` where `e`
 * may be a string).
 */
export function toError(value) {
  if (value instanceof Error) return value;
  if (typeof value === 'string') return new Error(value);
  try {
    return new Error(JSON.stringify(value));
  } catch {
    return new Error(String(value));
  }
}
