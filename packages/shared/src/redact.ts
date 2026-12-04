const SETHU_TOKEN_PATTERN = /sk_sethu_[A-Za-z0-9_-]+/g;
export function createRedactor(secrets: readonly (string | undefined)[]) {
  const values = [...new Set(secrets.filter((v): v is string => Boolean(v)))].sort((a, b) => b.length - a.length);
  return (input: unknown): string => {
    let output = typeof input === 'string' ? input : JSON.stringify(input);
    for (const secret of values) output = output.split(secret).join('[REDACTED]');
    return output.replace(SETHU_TOKEN_PATTERN, '[REDACTED]');
  };
}
