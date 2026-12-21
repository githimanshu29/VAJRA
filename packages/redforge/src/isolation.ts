export class RedForgeIsolationError extends Error {
  public readonly target: string;

  constructor(target: string, message: string) {
    super(message);
    this.name = 'RedForgeIsolationError';
    this.target = target;
  }
}

const ALLOWED_LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

/**
 * Hard safety boundary for RedForge:
 * - Never executes against production (`NODE_ENV === 'production'`).
 * - Permits ONLY in-memory mocks (`target === 'in-memory'`) or explicit loopback URLs.
 * - Rejects all external / third-party hosts so adversarial tests never hit unauthorized systems.
 */
export function assertIsolatedTarget(
  target: string,
  nodeEnv: string | undefined = process.env['NODE_ENV'],
): void {
  if (nodeEnv === 'production') {
    throw new RedForgeIsolationError(
      target,
      'RedForge must never execute when NODE_ENV is production.',
    );
  }
  if (target === 'in-memory') {
    return;
  }

  let parsed: URL;
  try {
    parsed = new URL(target);
  } catch {
    throw new RedForgeIsolationError(
      target,
      `RedForge target "${target}" is neither "in-memory" nor a valid loopback URL.`,
    );
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new RedForgeIsolationError(
      target,
      `RedForge rejects unsupported protocol "${parsed.protocol}".`,
    );
  }

  if (!ALLOWED_LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new RedForgeIsolationError(
      target,
      `RedForge rejects non-loopback target host "${parsed.hostname}". Only isolated test systems are allowed.`,
    );
  }
}
