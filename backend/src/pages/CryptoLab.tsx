import React, { useState } from 'react';
import { Tabs, TabItem } from '../components/common/Tabs';
import {
  computeHash,
  computeMD5,
  computeSHA3,
  generateHMAC,
  encryptAESGCM,
  decryptAESGCM,
  generateRSAKeyPair,
  encryptRSA,
  decryptRSA,
  generateECDSAKeyPair,
  signECDSA,
  verifyECDSA,
  runPasswordHashBenchmark,
} from '../lib/webCrypto';
import { useToast } from '../context/ToastContext';
import { apiClient } from '../api/client';
import {
  Binary,
  Hash,
  Key,
  Lock,
  Unlock,
  ShieldCheck,
  FileSignature,
  Copy,
  Check,
  AlertTriangle,
  Info,
  RefreshCw,
  Sliders,
} from 'lucide-react';

export const CryptoLab: React.FC = () => {
  const { showToast } = useToast();
  const [activeTab, setActiveTab] = useState('hashing');
  const [copiedField, setCopiedField] = useState<string | null>(null);

  const copyToClipboard = (text: string, fieldId: string) => {
    if (!text) return;
    navigator.clipboard.writeText(text);
    setCopiedField(fieldId);
    showToast('Copied to clipboard!', 'info');
    setTimeout(() => setCopiedField(null), 2000);
  };

  // 1. Hashing State
  const [hashAlgorithm, setHashAlgorithm] = useState<'SHA-256' | 'SHA-512' | 'SHA-3' | 'MD5'>('SHA-256');
  const [execMode, setExecMode] = useState<'browser' | 'server'>('browser');
  const [hashInput, setHashInput] = useState('CyberGuard Enterprise Security 2026');
  const [hashOutput, setHashOutput] = useState('');
  const [isHashing, setIsHashing] = useState(false);

  const runHash = async () => {
    setIsHashing(true);
    try {
      if (execMode === 'server') {
        const res = await apiClient.crypto.runOperation('hash', {
          algorithm: hashAlgorithm,
          text: hashInput,
        });
        setHashOutput(res.hash);
        if (res.warning) showToast(res.warning, 'warning');
      } else if (hashAlgorithm === 'MD5') {
        setHashOutput(computeMD5(hashInput));
      } else if (hashAlgorithm === 'SHA-3') {
        const h = await computeSHA3(hashInput);
        setHashOutput(h);
      } else {
        const h = await computeHash(hashAlgorithm, hashInput);
        setHashOutput(h);
      }
    } catch (err: any) {
      showToast(err?.message || 'Hash operation failed.', 'error');
    } finally {
      setIsHashing(false);
    }
  };

  // 2. HMAC State
  const [hmacAlgo, setHmacAlgo] = useState<'SHA-256' | 'SHA-512'>('SHA-256');
  const [hmacKey, setHmacKey] = useState('super-secret-hmac-key-99');
  const [hmacMessage, setHmacMessage] = useState('Authorization: bearer-token-payload-2026');
  const [hmacOutput, setHmacOutput] = useState('');

  const runHmac = async () => {
    try {
      if (execMode === 'server') {
        const res = await apiClient.crypto.runOperation('hmac', {
          algorithm: hmacAlgo,
          secretKey: hmacKey,
          message: hmacMessage,
        });
        setHmacOutput(res.hmac);
      } else {
        const res = await generateHMAC(hmacAlgo, hmacKey, hmacMessage);
        setHmacOutput(res);
      }
    } catch (err: any) {
      showToast(err?.message || 'HMAC generation failed.', 'error');
    }
  };

  // 3. AES-GCM State
  const [aesPassphrase, setAesPassphrase] = useState('TopSecretMasterKey!2026');
  const [aesPlaintext, setAesPlaintext] = useState('Confidential biometric encryption token: #9048-A1');
  const [aesCiphertext, setAesCiphertext] = useState('');
  const [aesSalt, setAesSalt] = useState('');
  const [aesIv, setAesIv] = useState('');
  const [aesDecryptedText, setAesDecryptedText] = useState('');
  const [aesError, setAesError] = useState<string | null>(null);

  const runAesEncrypt = async () => {
    setAesError(null);
    try {
      const res =
        execMode === 'server'
          ? await apiClient.crypto.runOperation('aes-encrypt', {
              passphrase: aesPassphrase,
              plaintext: aesPlaintext,
            })
          : await encryptAESGCM(aesPassphrase, aesPlaintext);
      setAesCiphertext(res.ciphertext);
      setAesSalt(res.salt);
      setAesIv(res.iv);
      showToast(
        `Encrypted with AES-GCM 256-bit (${execMode === 'server' ? 'Server API' : 'Browser'})`,
        'success'
      );
    } catch (err: any) {
      setAesError(err.message || 'Encryption failed');
    }
  };

  const runAesDecrypt = async () => {
    setAesError(null);
    try {
      const plain =
        execMode === 'server'
          ? (
              await apiClient.crypto.runOperation('aes-decrypt', {
                passphrase: aesPassphrase,
                ciphertext: aesCiphertext,
                salt: aesSalt,
                iv: aesIv,
              })
            ).plaintext
          : await decryptAESGCM(aesPassphrase, aesCiphertext, aesSalt, aesIv);
      setAesDecryptedText(plain);
      showToast('Decrypted ciphertext successfully!', 'success');
    } catch {
      setAesError('Decryption failed. Ensure the passphrase, salt, and IV match.');
    }
  };

  // 4. RSA Asymmetric State
  const [rsaPubKeyPem, setRsaPubKeyPem] = useState('');
  const [rsaPrivKeyPem, setRsaPrivKeyPem] = useState('');
  const [rsaKeyObj, setRsaKeyObj] = useState<CryptoKeyPair | null>(null);
  const [rsaPlaintext, setRsaPlaintext] = useState('Asymmetric Secret Session Handshake Key: XYZ-909');
  const [rsaCiphertext, setRsaCiphertext] = useState('');
  const [rsaDecrypted, setRsaDecrypted] = useState('');
  const [isRsaLoading, setIsRsaLoading] = useState(false);

  const runRsaKeygen = async () => {
    setIsRsaLoading(true);
    try {
      if (execMode === 'server') {
        const res = await apiClient.crypto.runOperation('rsa-keygen', { keySize: 2048 });
        setRsaPubKeyPem(res.publicKeyPem);
        setRsaPrivKeyPem(res.privateKeyPem);
        setRsaKeyObj(null);
        showToast('Generated 2048-bit RSA-OAEP keypair via Server API', 'success');
      } else {
        const res = await generateRSAKeyPair();
        setRsaPubKeyPem(res.publicKeyPem);
        setRsaPrivKeyPem(res.privateKeyPem);
        setRsaKeyObj(res.cryptoKeyPair);
        showToast('Generated 2048-bit RSA-OAEP public/private keypair', 'success');
      }
    } catch (err: any) {
      showToast(err?.message || 'RSA key generation failed.', 'error');
    } finally {
      setIsRsaLoading(false);
    }
  };

  const runRsaEncrypt = async () => {
    if (execMode === 'server') {
      if (!rsaPubKeyPem) {
        showToast('Please generate an RSA keypair first!', 'warning');
        return;
      }
      try {
        const res = await apiClient.crypto.runOperation('rsa-encrypt', {
          publicKeyPem: rsaPubKeyPem,
          plaintext: rsaPlaintext,
        });
        setRsaCiphertext(res.ciphertext);
        showToast('Encrypted using RSA Public Key (Server API)', 'success');
      } catch (err: any) {
        showToast(err?.message || 'RSA encryption failed.', 'error');
      }
      return;
    }
    if (!rsaKeyObj) {
      showToast('Please generate an RSA keypair first!', 'warning');
      return;
    }
    const cipher = await encryptRSA(rsaKeyObj.publicKey, rsaPlaintext);
    setRsaCiphertext(cipher);
    showToast('Encrypted using RSA Public Key', 'success');
  };

  const runRsaDecrypt = async () => {
    if (!rsaCiphertext) return;
    if (execMode === 'server') {
      if (!rsaPrivKeyPem) return;
      try {
        const res = await apiClient.crypto.runOperation('rsa-decrypt', {
          privateKeyPem: rsaPrivKeyPem,
          ciphertext: rsaCiphertext,
        });
        setRsaDecrypted(res.plaintext);
        showToast('Decrypted using RSA Private Key (Server API)', 'success');
      } catch {
        showToast('RSA Decryption failed.', 'error');
      }
      return;
    }
    if (!rsaKeyObj) return;
    try {
      const plain = await decryptRSA(rsaKeyObj.privateKey, rsaCiphertext);
      setRsaDecrypted(plain);
      showToast('Decrypted using RSA Private Key', 'success');
    } catch {
      showToast('RSA Decryption failed.', 'error');
    }
  };

  // 5. ECC & Digital Signatures State
  const [eccKeyPair, setEccKeyPair] = useState<CryptoKeyPair | null>(null);
  const [eccPubKeyHex, setEccPubKeyHex] = useState('');
  const [eccPubKeyPem, setEccPubKeyPem] = useState('');
  const [eccPrivKeyPem, setEccPrivKeyPem] = useState('');
  const [eccMessage, setEccMessage] = useState('Transaction #4982: Authorize $10,000 transfer to Secure Escrow');
  const [eccSignature, setEccSignature] = useState('');
  const [eccVerifyResult, setEccVerifyResult] = useState<boolean | null>(null);

  const runEccKeygen = async () => {
    try {
      if (execMode === 'server') {
        const res = await apiClient.crypto.runOperation('ecdsa-keygen', {});
        setEccKeyPair(null);
        setEccPubKeyHex(res.publicKeyHex);
        setEccPubKeyPem(res.publicKeyPem);
        setEccPrivKeyPem(res.privateKeyPem);
        showToast('Generated ECDSA P-256 Keypair via Server API', 'success');
      } else {
        const res = await generateECDSAKeyPair();
        setEccKeyPair(res.cryptoKeyPair);
        setEccPubKeyHex(res.publicKeyHex);
        setEccPubKeyPem('');
        setEccPrivKeyPem('');
        showToast('Generated ECDSA P-256 Keypair', 'success');
      }
    } catch (err: any) {
      showToast(err?.message || 'ECDSA keygen failed.', 'error');
    }
  };

  const runEccSign = async () => {
    try {
      if (execMode === 'server') {
        if (!eccPrivKeyPem) {
          showToast('Generate ECDSA keypair first!', 'warning');
          return;
        }
        const res = await apiClient.crypto.runOperation('sign', {
          privateKeyPem: eccPrivKeyPem,
          message: eccMessage,
        });
        setEccSignature(res.signature);
        showToast('Digital signature generated via Server API', 'success');
        return;
      }
      if (!eccKeyPair) {
        showToast('Generate ECDSA keypair first!', 'warning');
        return;
      }
      const sig = await signECDSA(eccKeyPair.privateKey, eccMessage);
      setEccSignature(sig);
      showToast('Digital signature generated with private key', 'success');
    } catch (err: any) {
      showToast(err?.message || 'Signing failed.', 'error');
    }
  };

  const runEccVerify = async () => {
    if (!eccSignature) return;
    try {
      let isValid = false;
      if (execMode === 'server') {
        if (!eccPubKeyPem) return;
        const res = await apiClient.crypto.runOperation('verify', {
          publicKeyPem: eccPubKeyPem,
          signature: eccSignature,
          message: eccMessage,
        });
        isValid = Boolean(res.valid);
      } else {
        if (!eccKeyPair) return;
        isValid = await verifyECDSA(eccKeyPair.publicKey, eccSignature, eccMessage);
      }
      setEccVerifyResult(isValid);
      showToast(isValid ? 'Signature verified as Authentic!' : 'Invalid signature!', isValid ? 'success' : 'error');
    } catch (err: any) {
      showToast(err?.message || 'Verification failed.', 'error');
    }
  };

  // 6. Password Hashing Benchmark State
  const [benchPassword, setBenchPassword] = useState('Passphrase2026!');
  const [benchSaltHex, setBenchSaltHex] = useState('e82f9a1b4c3d8819');
  const [benchIterations, setBenchIterations] = useState(150000);
  const [benchResult, setBenchResult] = useState<{ hash: string; durationMs: number } | null>(null);
  const [isBenchmarking, setIsBenchmarking] = useState(false);

  const runBenchmark = async () => {
    setIsBenchmarking(true);
    try {
      const res =
        execMode === 'server'
          ? await apiClient.crypto.runOperation('password-benchmark', {
              password: benchPassword,
              saltHex: benchSaltHex,
              iterations: benchIterations,
            })
          : await runPasswordHashBenchmark(benchPassword, benchSaltHex, benchIterations);
      setBenchResult(res);
    } catch (err: any) {
      showToast(err?.message || 'Benchmark failed.', 'error');
    } finally {
      setIsBenchmarking(false);
    }
  };

  const tabs: TabItem[] = [
    { id: 'hashing', label: 'Hashing Algorithms', icon: <Hash className="w-3.5 h-3.5" /> },
    { id: 'hmac', label: 'HMAC Authentication', icon: <Key className="w-3.5 h-3.5" /> },
    { id: 'aes', label: 'AES-GCM (Symmetric)', icon: <Lock className="w-3.5 h-3.5" /> },
    { id: 'rsa', label: 'RSA Keygen (Asymmetric)', icon: <Unlock className="w-3.5 h-3.5" /> },
    { id: 'ecc', label: 'ECC Signatures', icon: <FileSignature className="w-3.5 h-3.5" /> },
    { id: 'password-hash', label: 'Password KDF Lab', icon: <ShieldCheck className="w-3.5 h-3.5" /> },
  ];

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5 mb-1">
            <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-500 border border-cyan-500/20">
              <Binary className="w-5 h-5" />
            </div>
            <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
              Web Crypto & Hash Laboratory
            </h1>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            {execMode === 'browser'
              ? 'Native in-browser execution powered by the W3C Web Cryptography API. Zero network requests.'
              : 'Mirroring operations directly on the FastAPI backend (/crypto/*) using Python cryptography.'}
          </p>
        </div>

        <div className="inline-flex rounded-lg border border-slate-200 dark:border-dark-border bg-white dark:bg-dark-surface p-1 text-xs font-semibold">
          <button
            onClick={() => setExecMode('browser')}
            className={`px-3 py-1.5 rounded-md transition-colors ${
              execMode === 'browser'
                ? 'bg-cyan-500 text-white'
                : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-dark-card'
            }`}
          >
            Browser (Web Crypto)
          </button>
          <button
            onClick={() => setExecMode('server')}
            className={`px-3 py-1.5 rounded-md transition-colors ${
              execMode === 'server'
                ? 'bg-cyan-500 text-white'
                : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-dark-card'
            }`}
          >
            Server API (/crypto/*)
          </button>
        </div>
      </div>

      {/* Tabs Navigation */}
      <Tabs tabs={tabs} activeTab={activeTab} onChange={setActiveTab} />

      {/* Tab Panels */}
      <div className="mt-4">
        {/* 1. HASHING TAB */}
        {activeTab === 'hashing' && (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-6 shadow-sm space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Cryptographic One-Way Hashing
                </h3>
                <div className="flex gap-1.5">
                  {(['SHA-256', 'SHA-512', 'SHA-3', 'MD5'] as const).map(algo => (
                    <button
                      key={algo}
                      onClick={() => setHashAlgorithm(algo)}
                      className={`px-2.5 py-1 text-xs font-semibold rounded-md border transition-colors ${
                        hashAlgorithm === algo
                          ? 'bg-cyan-500 text-white border-cyan-500'
                          : 'border-slate-200 dark:border-dark-border hover:bg-slate-50 dark:hover:bg-dark-card'
                      }`}
                    >
                      {algo}
                    </button>
                  ))}
                </div>
              </div>

              {hashAlgorithm === 'MD5' && (
                <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-500 text-xs flex items-start gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>
                    <strong>Cryptographic Weakness Warning:</strong> MD5 has suffered practical collision attacks since 2004 (Wang et al.). It is cryptographically broken and must never be used for digital certificates or integrity verification.
                  </span>
                </div>
              )}

              <div>
                <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                  Plaintext Input
                </label>
                <textarea
                  rows={3}
                  value={hashInput}
                  onChange={e => setHashInput(e.target.value)}
                  className="w-full p-3 text-xs font-mono rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg focus:outline-none focus:ring-2 focus:ring-cyan-500"
                />
              </div>

              <button
                type="button"
                onClick={runHash}
                disabled={isHashing}
                className="flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg bg-cyan-500 hover:bg-cyan-600 text-white shadow-sm transition-colors"
              >
                <Hash className="w-3.5 h-3.5" />
                <span>Compute {hashAlgorithm} Digest</span>
              </button>

              {hashOutput && (
                <div className="space-y-1 pt-2">
                  <div className="flex items-center justify-between text-xs font-semibold text-slate-700 dark:text-slate-300">
                    <span>Digest Output (Hexadecimal):</span>
                    <button
                      onClick={() => copyToClipboard(hashOutput, 'hash')}
                      className="text-cyan-500 hover:text-cyan-600 flex items-center gap-1"
                    >
                      {copiedField === 'hash' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>Copy Digest</span>
                    </button>
                  </div>
                  <div className="p-3.5 rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg font-mono text-xs break-all text-cyan-600 dark:text-cyan-400">
                    {hashOutput}
                  </div>
                </div>
              )}
            </div>

            {/* Explainer Card */}
            <div className="p-5 rounded-xl bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border shadow-sm text-xs space-y-3">
              <div className="flex items-center gap-2 text-cyan-500 font-semibold">
                <Info className="w-4 h-4" />
                <span>How Hashing Works</span>
              </div>
              <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                A cryptographic hash function maps arbitrary-length binary data to a fixed-size digest (e.g. 256 bits). Properties include:
              </p>
              <ul className="list-disc pl-4 space-y-1.5 text-slate-600 dark:text-slate-400">
                <li><strong>Pre-image Resistance:</strong> Computationally infeasible to reverse digest back to original message.</li>
                <li><strong>Avalanche Effect:</strong> Changing even a single bit in input completely randomizes the output digest.</li>
                <li><strong>Collision Resistance:</strong> Virtually impossible to find two distinct inputs yielding identical hash outputs.</li>
              </ul>
            </div>
          </div>
        )}

        {/* 2. HMAC TAB */}
        {activeTab === 'hmac' && (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-6 shadow-sm space-y-4">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Hash-based Message Authentication Code (HMAC)
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Verifies both data integrity and authenticity using a shared symmetric secret key.
              </p>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                    Algorithm
                  </label>
                  <select
                    value={hmacAlgo}
                    onChange={e => setHmacAlgo(e.target.value as any)}
                    className="w-full p-2.5 text-xs rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg focus:outline-none focus:ring-2 focus:ring-cyan-500"
                  >
                    <option value="SHA-256">HMAC-SHA-256</option>
                    <option value="SHA-512">HMAC-SHA-512</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                    Secret Key
                  </label>
                  <input
                    type="text"
                    value={hmacKey}
                    onChange={e => setHmacKey(e.target.value)}
                    className="w-full p-2.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg focus:outline-none focus:ring-2 focus:ring-cyan-500"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                  Message Payload
                </label>
                <textarea
                  rows={2}
                  value={hmacMessage}
                  onChange={e => setHmacMessage(e.target.value)}
                  className="w-full p-2.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg focus:outline-none focus:ring-2 focus:ring-cyan-500"
                />
              </div>

              <button
                type="button"
                onClick={runHmac}
                className="flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg bg-cyan-500 hover:bg-cyan-600 text-white shadow-sm transition-colors"
              >
                <Key className="w-3.5 h-3.5" />
                <span>Generate HMAC Tag</span>
              </button>

              {hmacOutput && (
                <div className="space-y-1 pt-2">
                  <div className="flex items-center justify-between text-xs font-semibold text-slate-700 dark:text-slate-300">
                    <span>HMAC Authentication Tag:</span>
                    <button
                      onClick={() => copyToClipboard(hmacOutput, 'hmac')}
                      className="text-cyan-500 hover:text-cyan-600 flex items-center gap-1"
                    >
                      {copiedField === 'hmac' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>Copy</span>
                    </button>
                  </div>
                  <div className="p-3.5 rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg font-mono text-xs break-all text-cyan-600 dark:text-cyan-400">
                    {hmacOutput}
                  </div>
                </div>
              )}
            </div>

            <div className="p-5 rounded-xl bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border shadow-sm text-xs space-y-3">
              <div className="flex items-center gap-2 text-cyan-500 font-semibold">
                <Info className="w-4 h-4" />
                <span>HMAC vs Plain Hashing</span>
              </div>
              <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                Plain hashes prove integrity against accidental corruption, but an adversary with access to modify the message could recompute a plain hash. HMAC incorporates a secret key into the inner and outer compression loops ($H(K \oplus opad \parallel H(K \oplus ipad \parallel M))$), guaranteeing that only holders of the secret key could produce the signature.
              </p>
            </div>
          </div>
        )}

        {/* 3. AES-GCM TAB */}
        {activeTab === 'aes' && (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-6 shadow-sm space-y-4">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                AES-GCM (256-bit Authenticated Encryption with PBKDF2)
              </h3>

              {aesError && (
                <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-500 text-xs">
                  {aesError}
                </div>
              )}

              <div>
                <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                  Passphrase (Key Derivation Material)
                </label>
                <input
                  type="text"
                  value={aesPassphrase}
                  onChange={e => setAesPassphrase(e.target.value)}
                  className="w-full p-2.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg focus:outline-none focus:ring-2 focus:ring-cyan-500"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                  Plaintext Message to Encrypt
                </label>
                <textarea
                  rows={2}
                  value={aesPlaintext}
                  onChange={e => setAesPlaintext(e.target.value)}
                  className="w-full p-2.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg focus:outline-none focus:ring-2 focus:ring-cyan-500"
                />
              </div>

              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={runAesEncrypt}
                  className="flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg bg-cyan-500 hover:bg-cyan-600 text-white shadow-sm transition-colors"
                >
                  <Lock className="w-3.5 h-3.5" />
                  <span>Encrypt with AES-GCM</span>
                </button>
                <button
                  type="button"
                  onClick={runAesDecrypt}
                  disabled={!aesCiphertext}
                  className="flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg border border-slate-200 dark:border-dark-border hover:bg-slate-50 dark:hover:bg-dark-card transition-colors disabled:opacity-40"
                >
                  <Unlock className="w-3.5 h-3.5" />
                  <span>Decrypt Ciphertext</span>
                </button>
              </div>

              {aesCiphertext && (
                <div className="space-y-3 pt-2">
                  <div>
                    <span className="text-[10px] uppercase font-bold text-slate-400 block mb-0.5">
                      Ciphertext (Base64 Encoded with GCM Auth Tag)
                    </span>
                    <div className="p-3 rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg font-mono text-xs break-all text-cyan-600 dark:text-cyan-400">
                      {aesCiphertext}
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-3 text-xs">
                    <div>
                      <span className="text-[10px] uppercase font-bold text-slate-400 block mb-0.5">PBKDF2 Salt (Hex)</span>
                      <div className="p-2 rounded border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg font-mono text-[11px] break-all">
                        {aesSalt}
                      </div>
                    </div>
                    <div>
                      <span className="text-[10px] uppercase font-bold text-slate-400 block mb-0.5">Random IV (Hex)</span>
                      <div className="p-2 rounded border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg font-mono text-[11px] break-all">
                        {aesIv}
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {aesDecryptedText && (
                <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs">
                  <span className="font-bold text-emerald-500 block mb-1">Decrypted Plaintext Verified:</span>
                  <span className="font-mono text-slate-800 dark:text-slate-100">{aesDecryptedText}</span>
                </div>
              )}
            </div>

            <div className="p-5 rounded-xl bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border shadow-sm text-xs space-y-3">
              <div className="flex items-center gap-2 text-cyan-500 font-semibold">
                <Info className="w-4 h-4" />
                <span>Why AES-GCM?</span>
              </div>
              <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                Galois/Counter Mode (GCM) provides Authenticated Encryption with Associated Data (AEAD). Beyond confidentiality, it appends an authentication tag to prevent bit-flipping attacks common in older CBC or CTR modes.
              </p>
            </div>
          </div>
        )}

        {/* 4. RSA TAB */}
        {activeTab === 'rsa' && (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-6 shadow-sm space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  RSA-OAEP 2048-bit Public Key Cryptography
                </h3>
                <button
                  type="button"
                  onClick={runRsaKeygen}
                  disabled={isRsaLoading}
                  className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg bg-cyan-500 hover:bg-cyan-600 text-white shadow-sm transition-colors"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${isRsaLoading ? 'animate-spin' : ''}`} />
                  <span>Generate RSA Key Pair</span>
                </button>
              </div>

              {rsaPubKeyPem ? (
                <div className="space-y-4 text-xs">
                  <div>
                    <label className="block font-semibold text-slate-700 dark:text-slate-300 mb-1">
                      Public Key (X.509 SPKI PEM)
                    </label>
                    <textarea
                      rows={4}
                      readOnly
                      value={rsaPubKeyPem}
                      className="w-full p-2.5 font-mono text-[10px] rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg text-slate-600 dark:text-slate-400 select-all"
                    />
                  </div>

                  <div>
                    <label className="block font-semibold text-slate-700 dark:text-slate-300 mb-1">
                      Message to Encrypt with Public Key
                    </label>
                    <input
                      type="text"
                      value={rsaPlaintext}
                      onChange={e => setRsaPlaintext(e.target.value)}
                      className="w-full p-2.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg focus:outline-none focus:ring-2 focus:ring-cyan-500"
                    />
                  </div>

                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={runRsaEncrypt}
                      className="flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg bg-cyan-500 hover:bg-cyan-600 text-white shadow-sm"
                    >
                      <Lock className="w-3.5 h-3.5" />
                      <span>Encrypt with Public Key</span>
                    </button>
                    <button
                      type="button"
                      onClick={runRsaDecrypt}
                      disabled={!rsaCiphertext}
                      className="flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg border border-slate-200 dark:border-dark-border hover:bg-slate-50 dark:hover:bg-dark-card transition-colors disabled:opacity-40"
                    >
                      <Unlock className="w-3.5 h-3.5" />
                      <span>Decrypt with Private Key</span>
                    </button>
                  </div>

                  {rsaCiphertext && (
                    <div>
                      <span className="text-[10px] uppercase font-bold text-slate-400 block mb-0.5">
                        Encrypted Ciphertext (Base64)
                      </span>
                      <div className="p-3 rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg font-mono text-[11px] break-all text-cyan-600 dark:text-cyan-400">
                        {rsaCiphertext}
                      </div>
                    </div>
                  )}

                  {rsaDecrypted && (
                    <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30">
                      <span className="font-bold text-emerald-500 block mb-1">RSA Decrypted Result:</span>
                      <span className="font-mono text-slate-800 dark:text-slate-100">{rsaDecrypted}</span>
                    </div>
                  )}
                </div>
              ) : (
                <div className="p-8 text-center border-2 border-dashed border-slate-200 dark:border-dark-border rounded-xl">
                  <p className="text-xs text-slate-500 dark:text-slate-400 mb-3">
                    Click above to generate a 2048-bit RSA keypair in your browser using Web Crypto.
                  </p>
                </div>
              )}
            </div>

            <div className="p-5 rounded-xl bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border shadow-sm text-xs space-y-3">
              <div className="flex items-center gap-2 text-cyan-500 font-semibold">
                <Info className="w-4 h-4" />
                <span>Asymmetric Principles</span>
              </div>
              <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                Asymmetric cryptography uses mathematical trapdoor functions (e.g., factoring large semiprimes). Data encrypted with the public key can only be decrypted by the matching private key, resolving the key-exchange problem across public networks.
              </p>
            </div>
          </div>
        )}

        {/* 5. ECC TAB */}
        {activeTab === 'ecc' && (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-6 shadow-sm space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  ECDSA Digital Signatures (NIST P-256 Curve)
                </h3>
                <button
                  type="button"
                  onClick={runEccKeygen}
                  className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg bg-cyan-500 hover:bg-cyan-600 text-white shadow-sm"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>Generate P-256 Keys</span>
                </button>
              </div>

              {eccPubKeyHex ? (
                <div className="space-y-4 text-xs">
                  <div>
                    <span className="text-[10px] uppercase font-bold text-slate-400 block mb-0.5">
                      ECDSA Public Key (Raw Hex)
                    </span>
                    <div className="p-2.5 rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg font-mono text-[10px] break-all text-slate-600 dark:text-slate-400">
                      {eccPubKeyHex}
                    </div>
                  </div>

                  <div>
                    <label className="block font-semibold text-slate-700 dark:text-slate-300 mb-1">
                      Message Payload to Sign
                    </label>
                    <textarea
                      rows={2}
                      value={eccMessage}
                      onChange={e => setEccMessage(e.target.value)}
                      className="w-full p-2.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg focus:outline-none focus:ring-2 focus:ring-cyan-500"
                    />
                  </div>

                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={runEccSign}
                      className="flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg bg-cyan-500 hover:bg-cyan-600 text-white shadow-sm"
                    >
                      <FileSignature className="w-3.5 h-3.5" />
                      <span>Sign Message</span>
                    </button>
                    <button
                      type="button"
                      onClick={runEccVerify}
                      disabled={!eccSignature}
                      className="flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg border border-slate-200 dark:border-dark-border hover:bg-slate-50 dark:hover:bg-dark-card transition-colors disabled:opacity-40"
                    >
                      <ShieldCheck className="w-3.5 h-3.5" />
                      <span>Verify Signature</span>
                    </button>
                  </div>

                  {eccSignature && (
                    <div>
                      <span className="text-[10px] uppercase font-bold text-slate-400 block mb-0.5">
                        Digital Signature (IEEE P1363 Hex)
                      </span>
                      <div className="p-3 rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg font-mono text-xs break-all text-cyan-600 dark:text-cyan-400">
                        {eccSignature}
                      </div>
                    </div>
                  )}

                  {eccVerifyResult !== null && (
                    <div
                      className={`p-3 rounded-lg border ${
                        eccVerifyResult
                          ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-500'
                          : 'bg-rose-500/10 border-rose-500/30 text-rose-500'
                      }`}
                    >
                      <span className="font-bold block">
                        {eccVerifyResult
                          ? 'Digital Signature Valid! Message integrity & origin verified.'
                          : 'Signature Verification Failed! Data was modified or key is mismatched.'}
                      </span>
                    </div>
                  )}
                </div>
              ) : (
                <div className="p-8 text-center border-2 border-dashed border-slate-200 dark:border-dark-border rounded-xl">
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Click above to generate an ECDSA P-256 keypair for digital signing and verification.
                  </p>
                </div>
              )}
            </div>

            <div className="p-5 rounded-xl bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border shadow-sm text-xs space-y-3">
              <div className="flex items-center gap-2 text-cyan-500 font-semibold">
                <Info className="w-4 h-4" />
                <span>Elliptic Curve Advantages</span>
              </div>
              <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                Elliptic Curve Cryptography (ECC) achieves equivalent cryptographic security to RSA with significantly smaller key sizes (256-bit ECC matches 3072-bit RSA), resulting in drastically reduced CPU cycles and bandwidth overhead.
              </p>
            </div>
          </div>
        )}

        {/* 6. PASSWORD HASHING DEMO TAB */}
        {activeTab === 'password-hash' && (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border rounded-xl p-6 shadow-sm space-y-4">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Key Derivation & GPU Defense Benchmark (PBKDF2 / Argon2 Simulation)
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Demonstrates how intentional iteration cost stretching forces attackers to spend seconds per guess on GPUs instead of millions per second.
              </p>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
                <div>
                  <label className="block font-semibold text-slate-700 dark:text-slate-300 mb-1">
                    Password Input
                  </label>
                  <input
                    type="text"
                    value={benchPassword}
                    onChange={e => setBenchPassword(e.target.value)}
                    className="w-full p-2.5 font-mono rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg focus:outline-none focus:ring-2 focus:ring-cyan-500"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 dark:text-slate-300 mb-1">
                    Salt (Cryptographic Nonce Hex)
                  </label>
                  <input
                    type="text"
                    value={benchSaltHex}
                    onChange={e => setBenchSaltHex(e.target.value)}
                    className="w-full p-2.5 font-mono rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg focus:outline-none focus:ring-2 focus:ring-cyan-500"
                  />
                </div>
              </div>

              <div>
                <div className="flex justify-between text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5">
                  <span>Iteration Stretching Rounds:</span>
                  <span className="font-mono text-cyan-600 dark:text-cyan-400">
                    {benchIterations.toLocaleString()} rounds
                  </span>
                </div>
                <input
                  type="range"
                  min="10000"
                  max="500000"
                  step="10000"
                  value={benchIterations}
                  onChange={e => setBenchIterations(Number(e.target.value))}
                  className="w-full accent-cyan-500 cursor-pointer"
                />
              </div>

              <button
                type="button"
                onClick={runBenchmark}
                disabled={isBenchmarking}
                className="flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg bg-cyan-500 hover:bg-cyan-600 text-white shadow-sm transition-colors disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isBenchmarking ? 'animate-spin' : ''}`} />
                <span>{isBenchmarking ? 'Computing Hash Rounds...' : 'Execute Live Benchmark'}</span>
              </button>

              {benchResult && (
                <div className="space-y-3 pt-3">
                  <div className="p-4 rounded-xl bg-slate-50 dark:bg-dark-card border border-slate-200 dark:border-dark-border flex items-center justify-between">
                    <div>
                      <span className="text-[10px] uppercase font-bold text-slate-400 block">Execution Latency</span>
                      <span className="text-2xl font-bold font-mono text-cyan-500">
                        {benchResult.durationMs} ms
                      </span>
                    </div>
                    <div className="text-right">
                      <span className="text-[10px] uppercase font-bold text-slate-400 block">Attacker Cost Factor</span>
                      <span className="text-xs font-semibold text-emerald-500">
                        ~{Math.round(1000 / benchResult.durationMs)} guesses/sec per core
                      </span>
                    </div>
                  </div>

                  <div>
                    <span className="text-[10px] uppercase font-bold text-slate-400 block mb-0.5">
                      Derived Key Bits (Hex)
                    </span>
                    <div className="p-3 rounded-lg border border-slate-200 dark:border-dark-border bg-slate-50 dark:bg-dark-bg font-mono text-xs break-all text-slate-700 dark:text-slate-300">
                      {benchResult.hash}
                    </div>
                  </div>
                </div>
              )}
            </div>

            <div className="p-5 rounded-xl bg-white dark:bg-dark-surface border border-slate-200 dark:border-dark-border shadow-sm text-xs space-y-3">
              <div className="flex items-center gap-2 text-cyan-500 font-semibold">
                <Info className="w-4 h-4" />
                <span>Why Salt & Cost Matter</span>
              </div>
              <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                Standard hashes (like SHA-256) execute in nanoseconds, allowing custom GPU arrays to test billions of guesses per second. Key Derivation Functions (Argon2, bcrypt, PBKDF2) force high computation and memory overhead to nullify brute-force scalability.
              </p>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
