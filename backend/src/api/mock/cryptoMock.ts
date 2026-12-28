import {
  computeHash,
  computeMD5,
  computeSHA3,
  generateHMAC,
  encryptAESGCM,
  decryptAESGCM,
  generateRSAKeyPair,
  runPasswordHashBenchmark,
} from '../../lib/webCrypto';

export async function mockCryptoOperation(operation: string, payload: any): Promise<any> {
  switch (operation) {
    case 'hash': {
      const { algorithm, text } = payload;
      if (algorithm === 'MD5') {
        const hash = computeMD5(text || '');
        return {
          algorithm,
          hash,
          isDeprecated: true,
          warning: 'MD5 is cryptographically compromised due to collision vulnerabilities. Never use in security contexts.',
        };
      }
      if (algorithm === 'SHA-3') {
        const hash = await computeSHA3(text || '');
        return { algorithm, hash, isDeprecated: false };
      }
      const hash = await computeHash(algorithm, text || '');
      return { algorithm, hash, isDeprecated: false };
    }

    case 'hmac': {
      const { algorithm = 'SHA-256', secretKey, message } = payload;
      const hmac = await generateHMAC(algorithm, secretKey || '', message || '');
      return { algorithm, hmac };
    }

    case 'aes-encrypt': {
      const { passphrase, plaintext } = payload;
      const result = await encryptAESGCM(passphrase, plaintext);
      return result;
    }

    case 'aes-decrypt': {
      const { passphrase, ciphertext, salt, iv } = payload;
      const plaintext = await decryptAESGCM(passphrase, ciphertext, salt, iv);
      return { plaintext };
    }

    case 'rsa-keygen': {
      const { publicKeyPem, privateKeyPem } = await generateRSAKeyPair();
      return {
        keyType: 'RSA-OAEP 2048-bit',
        publicKeyPem,
        privateKeyPem,
      };
    }

    case 'password-benchmark': {
      const { password, saltHex, iterations = 100000 } = payload;
      const result = await runPasswordHashBenchmark(password, saltHex, iterations);
      return result;
    }

    default:
      throw new Error(`Unsupported crypto operation: ${operation}`);
  }
}
