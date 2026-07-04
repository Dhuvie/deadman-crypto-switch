import secrets from './secrets';

// ----------------------------------------------------
// Hex / Buffer conversion helpers
// ----------------------------------------------------
export function bufToHex(buffer: ArrayBuffer): string {
  return Array.from(new Uint8Array(buffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function hexToBuf(hex: string): ArrayBuffer {
  const bytes = hex.match(/.{1,2}/g)?.map((byte) => parseInt(byte, 16)) || [];
  return new Uint8Array(bytes).buffer;
}

// ----------------------------------------------------
// File Encryption / Decryption
// ----------------------------------------------------
export async function generateSymmetricKey(): Promise<CryptoKey> {
  return await window.crypto.subtle.generateKey(
    {
      name: 'AES-GCM',
      length: 256,
    },
    true,
    ['encrypt', 'decrypt']
  );
}

export async function encryptFile(
  file: File,
  key: CryptoKey
): Promise<{ ciphertext: ArrayBuffer; ivHex: string }> {
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const fileData = await file.arrayBuffer();

  const ciphertext = await window.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv,
    },
    key,
    fileData
  );

  return {
    ciphertext,
    ivHex: bufToHex(iv.buffer),
  };
}

export async function decryptFile(
  ciphertext: ArrayBuffer,
  ivHex: string,
  keyHex: string
): Promise<ArrayBuffer> {
  const iv = new Uint8Array(hexToBuf(ivHex));
  const keyBuffer = new Uint8Array(hexToBuf(keyHex));

  const key = await window.crypto.subtle.importKey(
    'raw',
    keyBuffer,
    { name: 'AES-GCM' },
    true,
    ['encrypt', 'decrypt']
  );

  return await window.crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: iv,
    },
    key,
    ciphertext
  );
}

// ----------------------------------------------------
// Shamir's Secret Sharing (SSS) for symmetric key
// ----------------------------------------------------
export async function splitKey(
  key: CryptoKey,
  shares: number = 5,
  threshold: number = 3
): Promise<string[]> {
  const exported = await window.crypto.subtle.exportKey('raw', key);
  const keyHex = bufToHex(exported);

  // secrets.share expects a hex string
  const shards: string[] = secrets.share(keyHex, shares, threshold);
  return shards;
}

export function recombineShards(shards: string[]): string {
  // secrets.combine returns the original hex string
  return secrets.combine(shards);
}

// ----------------------------------------------------
// Passphrase-based Shard Protection (Zero-Knowledge)
// ----------------------------------------------------
async function derivePassphraseKey(
  passphrase: string,
  salt: Uint8Array
): Promise<CryptoKey> {
  const encoder = new TextEncoder();
  const baseKey = await window.crypto.subtle.importKey(
    'raw',
    encoder.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  return await window.crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as BufferSource,
      iterations: 100000,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
}

export async function encryptShard(
  shard: string,
  passphrase: string
): Promise<{ encryptedShardHex: string; saltHex: string; ivHex: string }> {
  const salt = window.crypto.getRandomValues(new Uint8Array(16));
  const iv = window.crypto.getRandomValues(new Uint8Array(12));

  const derivedKey = await derivePassphraseKey(passphrase, salt);
  const shardBytes = new TextEncoder().encode(shard);

  const encrypted = await window.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv,
    },
    derivedKey,
    shardBytes
  );

  return {
    encryptedShardHex: bufToHex(encrypted),
    saltHex: bufToHex(salt.buffer),
    ivHex: bufToHex(iv.buffer),
  };
}

export async function decryptShard(
  encryptedShardHex: string,
  passphrase: string,
  saltHex: string,
  ivHex: string
): Promise<string> {
  const salt = new Uint8Array(hexToBuf(saltHex));
  const iv = new Uint8Array(hexToBuf(ivHex));
  const encrypted = new Uint8Array(hexToBuf(encryptedShardHex));

  const derivedKey = await derivePassphraseKey(passphrase, salt);

  const decrypted = await window.crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: iv,
    },
    derivedKey,
    encrypted
  );

  return new TextDecoder().decode(decrypted);
}
