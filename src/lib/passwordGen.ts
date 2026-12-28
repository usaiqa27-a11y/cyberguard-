/**
 * Cryptographically Secure Password Generator (CSPRNG)
 * Utilizes Web Crypto API crypto.getRandomValues for unbiased pseudo-random character selection.
 */

export interface PasswordGenOptions {
  length: number;
  useUpper: boolean;
  useLower: boolean;
  useDigits: boolean;
  useSymbols: boolean;
  avoidAmbiguous: boolean;
}

const UPPER_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOWER_CHARS = 'abcdefghijklmnopqrstuvwxyz';
const DIGIT_CHARS = '0123456789';
const SYMBOL_CHARS = '!@#$%^&*()_+-=[]{}|;:,.<>?';
const AMBIGUOUS_CHARS = new Set(['l', '1', 'I', 'o', '0', 'O', '|', '`', '\'', '"']);

/**
 * Generates an unbiased random integer in [0, max) using crypto.getRandomValues
 */
function getSecureRandomInt(max: number): number {
  if (max <= 0) return 0;
  const range = 256 - (256 % max);
  const buffer = new Uint8Array(1);

  let rand = 0;
  do {
    window.crypto.getRandomValues(buffer);
    rand = buffer[0];
  } while (rand >= range); // Discard to eliminate modulo bias

  return rand % max;
}

/**
 * Generates a cryptographically secure password meeting user options
 */
export function generateSecurePassword(options: PasswordGenOptions): string {
  const {
    length = 16,
    useUpper = true,
    useLower = true,
    useDigits = true,
    useSymbols = true,
    avoidAmbiguous = true,
  } = options;

  let upper = UPPER_CHARS;
  let lower = LOWER_CHARS;
  let digits = DIGIT_CHARS;
  let symbols = SYMBOL_CHARS;

  if (avoidAmbiguous) {
    upper = upper.split('').filter(c => !AMBIGUOUS_CHARS.has(c)).join('');
    lower = lower.split('').filter(c => !AMBIGUOUS_CHARS.has(c)).join('');
    digits = digits.split('').filter(c => !AMBIGUOUS_CHARS.has(c)).join('');
    symbols = symbols.split('').filter(c => !AMBIGUOUS_CHARS.has(c)).join('');
  }

  const enabledPools: string[] = [];
  if (useUpper && upper.length > 0) enabledPools.push(upper);
  if (useLower && lower.length > 0) enabledPools.push(lower);
  if (useDigits && digits.length > 0) enabledPools.push(digits);
  if (useSymbols && symbols.length > 0) enabledPools.push(symbols);

  if (enabledPools.length === 0) {
    // Fallback if user unchecks all
    enabledPools.push(lower);
  }

  const combinedPool = enabledPools.join('');
  const passwordChars: string[] = [];

  // Guarantee at least 1 character from each selected category
  for (const pool of enabledPools) {
    const idx = getSecureRandomInt(pool.length);
    passwordChars.push(pool[idx]);
  }

  // Fill the remainder of the length
  while (passwordChars.length < length) {
    const idx = getSecureRandomInt(combinedPool.length);
    passwordChars.push(combinedPool[idx]);
  }

  // Fisher-Yates shuffle with CSPRNG
  for (let i = passwordChars.length - 1; i > 0; i--) {
    const j = getSecureRandomInt(i + 1);
    const temp = passwordChars[i];
    passwordChars[i] = passwordChars[j];
    passwordChars[j] = temp;
  }

  return passwordChars.join('');
}
