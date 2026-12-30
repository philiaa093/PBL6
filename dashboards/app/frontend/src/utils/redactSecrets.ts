export const SECRET_MASK = '***REDACTED***';

const PRESERVED_NUMERIC_KEYS = new Set([
  'prompt_tokens',
  'completion_tokens',
  'total_tokens',
  'input_tokens',
  'output_tokens',
  'max_tokens',
  'cached_tokens',
  'reasoning_tokens',
  'tokens',
  'token_count',
  'token_limit',
]);

const SECRET_KEY_NAMES = new Set([
  'api_key',
  'apikey',
  'authorization',
  'token',
  'password',
  'passwd',
  'secret',
  'cookie',
  'set_cookie',
  'bearer',
  'x_api_key',
  'csrf',
  'csrf_token',
  'csrftoken',
  'session',
  'sessionid',
  'session_id',
  'session_cookie',
  'credential',
  'credentials',
  'jwt',
  'access_token',
  'refresh_token',
  'private_key',
  'auth_header',
  'x_auth_token',
]);

function normalizeKey(key: string): string {
  return key
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, '_');
}

export function isSecretKey(key: string): boolean {
  const norm = normalizeKey(key);
  if (PRESERVED_NUMERIC_KEYS.has(norm)) return false;
  if (SECRET_KEY_NAMES.has(norm)) return true;
  if (norm === 'id' || norm.endsWith('_id') || norm.endsWith('_ids') || norm.endsWith('_count')) {
    return false;
  }
  if (
    norm.includes('api_key') ||
    norm.includes('apikey') ||
    norm.includes('password') ||
    norm.includes('passwd') ||
    norm.includes('secret') ||
    norm.includes('authorization') ||
    norm.includes('cookie') ||
    norm.includes('credential') ||
    norm.includes('bearer') ||
    norm.includes('csrf') ||
    norm.includes('jwt') ||
    norm === 'session' ||
    norm.endsWith('_token') ||
    norm.startsWith('token_')
  ) {
    return true;
  }
  return false;
}

function redactJsonText(input: string): string | null {
  try {
    const decoded: unknown = JSON.parse(input);
    const cleaned = JSON.stringify(redactDisplaySecrets(decoded));
    return cleaned === JSON.stringify(decoded) ? input : cleaned;
  } catch {
    return null;
  }
}

export function redactSecretString(input: string): string {
  if (!input) return input;
  let out = input;
  const trimmed = input.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[') || trimmed.startsWith('"')) {
    const cleaned = redactJsonText(input);
    if (cleaned !== null) return cleaned;
  }
  // Diagnostic messages can contain fragments of serialized key/value pairs.
  const start = out.indexOf('{');
  const end = out.lastIndexOf('}');
  if (start >= 0 && end > start) {
    const cleaned = redactJsonText(out.slice(start, end + 1));
    if (cleaned !== null) out = out.slice(0, start) + cleaned + out.slice(end + 1);
  }
  out = out.replace(
    /"([^"\\]+)"\s*:\s*("(?:\\.|[^"\\])*"|true|false|null|-?\d+(?:\.\d+)?)/g,
    (field, key: string) => isSecretKey(key) ? JSON.stringify(key) + ': ' + JSON.stringify(SECRET_MASK) : field
  );

  // Mask URL embedded user:pass@host credentials
  out = out.replace(/(https?:\/\/)([^:/@\s]+):([^/@\s]+)@/gi, `$1${SECRET_MASK}@`);

  // Mask Cookie: / Set-Cookie: / Authorization: / X-Api-Key: raw header strings
  out = out.replace(
    /\b(Set-Cookie|Cookie|Authorization|X-Api-Key|X-Auth-Token)\s*:\s*([^\r\n]+)/gi,
    (_m, hdr: string) => `${hdr}: ${SECRET_MASK}`
  );

  // Mask Bearer / Basic / ApiKey / Token auth schemes
  out = out.replace(
    /\b(Bearer|Basic|ApiKey|Token)\s+[A-Za-z0-9\-._~+/=]{4,}/gi,
    (_m, scheme: string) => `${scheme} ${SECRET_MASK}`
  );

  // Mask JWT tokens (including '=' padded signatures)
  out = out.replace(
    /\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*={0,2})?/g,
    SECRET_MASK
  );

  // Mask sk-... and tok_... tokens
  out = out.replace(/(^|[\s"'=:,;({[])(sk-[A-Za-z0-9_-]{6,})/g, `$1${SECRET_MASK}`);
  out = out.replace(/(^|[\s"'=:,;({[])(tok_[A-Za-z0-9_-]{4,})/g, `$1${SECRET_MASK}`);

  // Mask URL query params whose normalized key is sensitive (camelCase, snake_case, kebab-case)
  out = out.replace(
    /([?&])([A-Za-z0-9_.-]+)=([^&#\s"'()]*)/g,
    (match, prefix: string, paramKey: string) =>
      isSecretKey(paramKey) || paramKey.toLowerCase() === 'auth'
        ? `${prefix}${paramKey}=${SECRET_MASK}`
        : match
  );

  // Mask key=value cookie/inline secret assignments
  out = out.replace(
    /\b([A-Za-z0-9_-]+)\s*=\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s&;,"'()]+)/g,
    (match, k: string) =>
      isSecretKey(k) || k.toLowerCase() === 'auth' ? `${k}=${SECRET_MASK}` : match
  );

  return out;
}

function maskAllLeafSecrets(value: unknown, seen: WeakSet<object>): unknown {
  if (value === null || value === undefined || value === '') return value;
  if (typeof value !== 'object') return SECRET_MASK;
  if (seen.has(value)) return '[Circular]';
  seen.add(value);
  if (Array.isArray(value)) {
    return value.map((item) => maskAllLeafSecrets(item, seen));
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (k === '__proto__') continue;
    const safeKey = redactSecretString(k);
    const norm = normalizeKey(k);
    if (typeof v === 'number' && PRESERVED_NUMERIC_KEYS.has(norm)) {
      out[safeKey] = v;
    } else {
      out[safeKey] = maskAllLeafSecrets(v, seen);
    }
  }
  return out;
}

function redactRecursive(value: unknown, seen: WeakSet<object>): unknown {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') {
    return redactSecretString(value);
  }
  if (typeof value !== 'object') {
    return value;
  }
  if (seen.has(value)) {
    return '[Circular]';
  }
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => redactRecursive(item, seen));
  }

  const record = value as Record<string, unknown>;
  // Handle { name, value } header-style objects
  if (
    typeof record.name === 'string' &&
    Object.prototype.hasOwnProperty.call(record, 'value') &&
    isSecretKey(record.name)
  ) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(record)) {
      if (k !== '__proto__') out[redactSecretString(k)] = k === 'value' ? SECRET_MASK : redactRecursive(v, seen);
    }
    return out;
  }

  const result: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(record)) {
    if (k === '__proto__') continue;
    const safeKey = redactSecretString(k);
    const norm = normalizeKey(k);
    if (typeof v === 'number' && PRESERVED_NUMERIC_KEYS.has(norm)) {
      result[safeKey] = v;
      continue;
    }
    if (isSecretKey(k)) {
      if (v === null || v === undefined || v === '') {
        result[safeKey] = v;
      } else if (typeof v === 'object' && !Array.isArray(v)) {
        result[safeKey] = maskAllLeafSecrets(v, seen);
      } else {
        result[safeKey] = SECRET_MASK;
      }
      continue;
    }
    result[safeKey] = redactRecursive(v, seen);
  }
  return result;
}

export function redactDisplaySecrets<T>(value: T): T {
  return redactRecursive(value, new WeakSet<object>()) as T;
}

export const redactSecrets = redactDisplaySecrets;
