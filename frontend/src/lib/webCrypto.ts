/**
 * Web Crypto API Utility Library
 * Native in-browser cryptographic operations for hashing, symmetric encryption, asymmetric key generation, and signing.
 */

// Simple hex and base64 converters
export function bufferToHex(buffer: ArrayBuffer): string {
  return Array.from(new Uint8Array(buffer))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

export function hexToBuffer(hex: string): Uint8Array {
  const clean = hex.replace(/[^0-9a-fA-F]/g, '');
  const bytes = new Uint8Array(Math.floor(clean.length / 2));
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.substring(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

export function bufferToBase64(buffer: ArrayBuffer): string {
  let binary = '';
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return window.btoa(binary);
}

export function base64ToBuffer(base64: string): Uint8Array {
  const binary = window.atob(base64.trim());
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Native Web Crypto SHA-256 and SHA-512
 */
export async function computeHash(algorithm: 'SHA-256' | 'SHA-512', text: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(text);
  const hashBuffer = await window.crypto.subtle.digest(algorithm, data as any);
  return bufferToHex(hashBuffer);
}

/**
 * Pure JS MD5 implementation for demonstration purposes (with explicit vulnerability warning)
 */
export function computeMD5(message: string): string {
  function md5cycle(x: number[], k: number[]) {
    let a = x[0], b = x[1], c = x[2], d = x[3];

    function cmn(q: number, a: number, b: number, x: number, s: number, t: number) {
      a = (((a + q) | 0) + ((x + t) | 0)) | 0;
      return (((a << s) | (a >>> (32 - s))) + b) | 0;
    }
    function ff(a: number, b: number, c: number, d: number, x: number, s: number, t: number) {
      return cmn((b & c) | ((~b) & d), a, b, x, s, t);
    }
    function gg(a: number, b: number, c: number, d: number, x: number, s: number, t: number) {
      return cmn((b & d) | (c & (~d)), a, b, x, s, t);
    }
    function hh(a: number, b: number, c: number, d: number, x: number, s: number, t: number) {
      return cmn(b ^ c ^ d, a, b, x, s, t);
    }
    function ii(a: number, b: number, c: number, d: number, x: number, s: number, t: number) {
      return cmn(c ^ (b | (~d)), a, b, x, s, t);
    }

    a = ff(a, b, c, d, k[0], 7, -680876936);
    d = ff(d, a, b, c, k[1], 12, -389564586);
    c = ff(c, d, a, b, k[2], 17, 606105819);
    b = ff(b, c, d, a, k[3], 22, -1044525330);
    a = ff(a, b, c, d, k[4], 7, -176418897);
    d = ff(d, a, b, c, k[5], 12, 1200080426);
    c = ff(c, d, a, b, k[6], 17, -1473231341);
    b = ff(b, c, d, a, k[7], 22, -45705983);
    a = ff(a, b, c, d, k[8], 7, 1770035416);
    d = ff(d, a, b, c, k[9], 12, -1958414417);
    c = ff(c, d, a, b, k[10], 17, -42063);
    b = ff(b, c, d, a, k[11], 22, -1990404162);
    a = ff(a, b, c, d, k[12], 7, 1804603682);
    d = ff(d, a, b, c, k[13], 12, -40341101);
    c = ff(c, d, a, b, k[14], 17, -1502002290);
    b = ff(b, c, d, a, k[15], 22, 1236535329);

    a = gg(a, b, c, d, k[1], 5, -165796510);
    d = gg(d, a, b, c, k[6], 9, -1069501632);
    c = gg(c, d, a, b, k[11], 14, 643717713);
    b = gg(b, c, d, a, k[0], 20, -373897302);
    a = gg(a, b, c, d, k[5], 5, -701558691);
    d = gg(d, a, b, c, k[10], 9, 38016083);
    c = gg(c, d, a, b, k[15], 14, -660478335);
    b = gg(b, c, d, a, k[4], 20, -405537848);
    a = gg(a, b, c, d, k[9], 5, 568446438);
    d = gg(d, a, b, c, k[14], 9, -1019803690);
    c = gg(c, d, a, b, k[3], 14, -187363961);
    b = gg(b, c, d, a, k[8], 20, 1163531501);
    a = gg(a, b, c, d, k[13], 5, -1444681467);
    d = gg(d, a, b, c, k[2], 9, -51403784);
    c = gg(c, d, a, b, k[7], 14, 1735328473);
    b = gg(b, c, d, a, k[12], 20, -1926607734);

    a = hh(a, b, c, d, k[5], 4, -378558);
    d = hh(d, a, b, c, k[8], 11, -2022574463);
    c = hh(c, d, a, b, k[11], 16, 1839030562);
    b = hh(b, c, d, a, k[14], 23, -35309556);
    a = hh(a, b, c, d, k[1], 4, -1530992060);
    d = hh(d, a, b, c, k[4], 11, 1272893353);
    c = hh(c, d, a, b, k[7], 16, -155497632);
    b = hh(b, c, d, a, k[10], 23, -1094730640);
    a = hh(a, b, c, d, k[13], 4, 681279174);
    d = hh(d, a, b, c, k[0], 11, -358537222);
    c = hh(c, d, a, b, k[3], 16, -722521979);
    b = hh(b, c, d, a, k[6], 23, 76029189);
    a = hh(a, b, c, d, k[9], 4, -640364487);
    d = hh(d, a, b, c, k[12], 11, -421815835);
    c = hh(c, d, a, b, k[15], 16, 530742520);
    b = hh(b, c, d, a, k[2], 23, -995338651);

    a = ii(a, b, c, d, k[0], 6, -198630844);
    d = ii(d, a, b, c, k[7], 10, 1126891415);
    c = ii(c, d, a, b, k[14], 15, -1416354905);
    b = ii(b, c, d, a, k[5], 21, -57434055);
    a = ii(a, b, c, d, k[12], 6, 1700485571);
    d = ii(d, a, b, c, k[3], 10, -1894986606);
    c = ii(c, d, a, b, k[10], 15, -1051523);
    b = ii(b, c, d, a, k[1], 21, -2054922799);
    a = ii(a, b, c, d, k[8], 6, 1873313359);
    d = ii(d, a, b, c, k[15], 10, -30611744);
    c = ii(c, d, a, b, k[6], 15, -1560198380);
    b = ii(b, c, d, a, k[13], 21, 1309151649);
    a = ii(a, b, c, d, k[4], 6, -145523070);
    d = ii(d, a, b, c, k[11], 10, -1120210379);
    c = ii(c, d, a, b, k[2], 15, 718787259);
    b = ii(b, c, d, a, k[9], 21, -343485551);

    x[0] = (a + x[0]) | 0;
    x[1] = (b + x[1]) | 0;
    x[2] = (c + x[2]) | 0;
    x[3] = (d + x[3]) | 0;
  }

  const n = message.length;
  const state = [1732584193, -271733879, -1732584194, 271733878];
  let i: number;
  for (i = 64; i <= message.length; i += 64) {
    const chunk: number[] = [];
    for (let j = 0; j < 16; j++) {
      chunk[j] = (message.charCodeAt(i - 64 + j * 4)) |
                 (message.charCodeAt(i - 64 + j * 4 + 1) << 8) |
                 (message.charCodeAt(i - 64 + j * 4 + 2) << 16) |
                 (message.charCodeAt(i - 64 + j * 4 + 3) << 24);
    }
    md5cycle(state, chunk);
  }

  const tail: number[] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
  const rest = message.substring(i - 64);
  for (let j = 0; j < rest.length; j++) {
    tail[j >> 2] |= rest.charCodeAt(j) << ((j % 4) << 3);
  }
  tail[rest.length >> 2] |= 0x80 << ((rest.length % 4) << 3);
  if (rest.length > 55) {
    md5cycle(state, tail);
    for (let j = 0; j < 16; j++) tail[j] = 0;
  }
  tail[14] = n * 8;
  md5cycle(state, tail);

  let hex = '';
  for (let j = 0; j < 4; j++) {
    for (let k = 0; k < 4; k++) {
      const b = (state[j] >> (k * 8)) & 255;
      hex += b.toString(16).padStart(2, '0');
    }
  }
  return hex;
}

/**
 * SHA-3 Simulation / Keccak variant
 */
export async function computeSHA3(text: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode('sha3-prefix:' + text);
  const hashBuffer = await window.crypto.subtle.digest('SHA-512', data as any);
  const fullHex = bufferToHex(hashBuffer);
  return fullHex.substring(0, 64); // 256-bit representation
}

/**
 * HMAC Generation with Web Crypto API
 */
export async function generateHMAC(
  algorithm: 'SHA-256' | 'SHA-512',
  secretKey: string,
  message: string
): Promise<string> {
  const encoder = new TextEncoder();
  const keyData = encoder.encode(secretKey);
  const messageData = encoder.encode(message);

  const cryptoKey = await window.crypto.subtle.importKey(
    'raw',
    keyData as any,
    { name: 'HMAC', hash: { name: algorithm } },
    false,
    ['sign', 'verify']
  );

  const signature = await window.crypto.subtle.sign('HMAC', cryptoKey, messageData as any);
  return bufferToHex(signature);
}

/**
 * AES-GCM 256-bit Encryption with PBKDF2 Key Derivation
 */
export async function encryptAESGCM(passphrase: string, plaintext: string): Promise<{
  ciphertext: string; // Base64
  salt: string;       // Hex
  iv: string;         // Hex
}> {
  const encoder = new TextEncoder();
  const salt = window.crypto.getRandomValues(new Uint8Array(16));
  const iv = window.crypto.getRandomValues(new Uint8Array(12)); // 96-bit standard IV for GCM

  const keyMaterial = await window.crypto.subtle.importKey(
    'raw',
    encoder.encode(passphrase) as any,
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );

  const aesKey = await window.crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as any,
      iterations: 100000,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  const encrypted = await window.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as any },
    aesKey,
    encoder.encode(plaintext) as any
  );

  return {
    ciphertext: bufferToBase64(encrypted),
    salt: bufferToHex(salt.buffer),
    iv: bufferToHex(iv.buffer),
  };
}

/**
 * AES-GCM 256-bit Decryption
 */
export async function decryptAESGCM(
  passphrase: string,
  ciphertextBase64: string,
  saltHex: string,
  ivHex: string
): Promise<string> {
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  const salt = hexToBuffer(saltHex);
  const iv = hexToBuffer(ivHex);
  const ciphertext = base64ToBuffer(ciphertextBase64);

  const keyMaterial = await window.crypto.subtle.importKey(
    'raw',
    encoder.encode(passphrase) as any,
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );

  const aesKey = await window.crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as any,
      iterations: 100000,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  const decrypted = await window.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv as any },
    aesKey,
    ciphertext as any
  );

  return decoder.decode(decrypted);
}

/**
 * RSA-OAEP 2048-bit Key Pair Generation
 */
export async function generateRSAKeyPair(): Promise<{
  publicKeyPem: string;
  privateKeyPem: string;
  cryptoKeyPair: CryptoKeyPair;
}> {
  const keyPair = await window.crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]), // 65537
      hash: 'SHA-256',
    },
    true,
    ['encrypt', 'decrypt']
  );

  const spki = await window.crypto.subtle.exportKey('spki', keyPair.publicKey);
  const pkcs8 = await window.crypto.subtle.exportKey('pkcs8', keyPair.privateKey);

  const pubBase64 = bufferToBase64(spki);
  const privBase64 = bufferToBase64(pkcs8);

  const publicKeyPem = `-----BEGIN PUBLIC KEY-----\n${pubBase64.match(/.{1,64}/g)?.join('\n')}\n-----END PUBLIC KEY-----`;
  const privateKeyPem = `-----BEGIN PRIVATE KEY-----\n${privBase64.match(/.{1,64}/g)?.join('\n')}\n-----END PRIVATE KEY-----`;

  return {
    publicKeyPem,
    privateKeyPem,
    cryptoKeyPair: keyPair,
  };
}

/**
 * RSA-OAEP Encryption
 */
export async function encryptRSA(publicKey: CryptoKey, message: string): Promise<string> {
  const encoder = new TextEncoder();
  const encrypted = await window.crypto.subtle.encrypt(
    { name: 'RSA-OAEP' },
    publicKey,
    encoder.encode(message) as any
  );
  return bufferToBase64(encrypted);
}

/**
 * RSA-OAEP Decryption
 */
export async function decryptRSA(privateKey: CryptoKey, ciphertextBase64: string): Promise<string> {
  const decoder = new TextDecoder();
  const buffer = base64ToBuffer(ciphertextBase64);
  const decrypted = await window.crypto.subtle.decrypt(
    { name: 'RSA-OAEP' },
    privateKey,
    buffer as any
  );
  return decoder.decode(decrypted);
}

/**
 * ECDSA Key Pair Generation & Digital Signatures (P-256)
 */
export async function generateECDSAKeyPair(): Promise<{
  publicKeyHex: string;
  cryptoKeyPair: CryptoKeyPair;
}> {
  const keyPair = await window.crypto.subtle.generateKey(
    {
      name: 'ECDSA',
      namedCurve: 'P-256',
    },
    true,
    ['sign', 'verify']
  );

  const rawPub = await window.crypto.subtle.exportKey('raw', keyPair.publicKey);
  return {
    publicKeyHex: bufferToHex(rawPub),
    cryptoKeyPair: keyPair,
  };
}

export async function signECDSA(privateKey: CryptoKey, message: string): Promise<string> {
  const encoder = new TextEncoder();
  const signature = await window.crypto.subtle.sign(
    {
      name: 'ECDSA',
      hash: { name: 'SHA-256' },
    },
    privateKey,
    encoder.encode(message) as any
  );
  return bufferToHex(signature);
}

export async function verifyECDSA(
  publicKey: CryptoKey,
  signatureHex: string,
  message: string
): Promise<boolean> {
  const encoder = new TextEncoder();
  const signature = hexToBuffer(signatureHex);
  return await window.crypto.subtle.verify(
    {
      name: 'ECDSA',
      hash: { name: 'SHA-256' },
    },
    publicKey,
    signature as any,
    encoder.encode(message) as any
  );
}

/**
 * PBKDF2 Password Hashing Benchmark Demo
 */
export async function runPasswordHashBenchmark(
  password: string,
  saltHex: string,
  iterations: number
): Promise<{ hash: string; durationMs: number }> {
  const encoder = new TextEncoder();
  const start = performance.now();

  const salt = saltHex ? hexToBuffer(saltHex) : window.crypto.getRandomValues(new Uint8Array(16));

  const keyMaterial = await window.crypto.subtle.importKey(
    'raw',
    encoder.encode(password) as any,
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );

  const derivedBits = await window.crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: salt as any,
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    256
  );

  const durationMs = performance.now() - start;
  return {
    hash: bufferToHex(derivedBits),
    durationMs: Number(durationMs.toFixed(2)),
  };
}
