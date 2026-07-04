export interface WebAuthnCredential {
  credentialID: string;
  publicKey: string; // Base64url or hex
  counter: number;
  transports?: AuthenticatorTransport[];
}

export interface Heir {
  email: string;
  nickname: string;
  encryptedShard: string; // The encrypted SSS shard (base64 or hex)
  salt: string;            // The salt used to derive the decryption key from the heir's passphrase
  iv: string;              // The IV used to encrypt the shard
}

export interface SwitchConfig {
  isActive: boolean;
  filename: string;
  mimeType: string;
  fileIv: string;          // IV for the encrypted file (hex)
  fileSize: number;
  lastCheckIn: number;     // Timestamp (epoch ms)
  missedCheckIns: number;  // 0, 1, 2, or 3
  status: 'secure' | 'warning' | 'urgent' | 'activated';
  encryptedFileKey?: string; // Reference key to storage payload
}

export interface User {
  email: string;
  credentials: WebAuthnCredential[];
  currentChallenge?: string; // Active WebAuthn challenge
  switch?: SwitchConfig;
  heirs?: Heir[];
}
