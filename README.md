# Secure Dead-Man Switch System

This repository contains the complete implementation of a Secure Dead-Man Switch System. The application is divided into a React-based frontend and an Express-based backend. It is designed to allow individuals to store encrypted files that are automatically made accessible to designated heirs if the owner fails to perform periodic biometric check-ins.

The system uses a zero-knowledge cryptographic model. All file encryption, key splitting, and shard encryption tasks are executed client-side. The backend server and storage layers never have access to the raw files, the unencrypted shards, or the master decryption keys.

---

## System Architecture

The project is structured as a monorepo consisting of two primary components:

1. **Frontend**: A React application built with TypeScript and Vite. It handles user registration, login, cryptographic operations, file encryption, shard preparation, and key recombination.
2. **Backend**: An Express server built with TypeScript. It manages metadata storage, serves pre-signed upload and download URLs, logs emails, and triggers the automated release process via a scheduler endpoint.

---

## Cryptographic Design

The zero-knowledge security architecture is implemented using the following standards:

### 1. Payload Encryption
Before any file is uploaded, the frontend generates a cryptographically secure 256-bit symmetric key for the Advanced Encryption Standard in Galois/Counter Mode (AES-GCM 256). The file is encrypted locally using this symmetric key and a random 12-byte Initialization Vector (IV).

### 2. Shamir's Secret Sharing Scheme (SSSS)
The 256-bit symmetric key is split into a specified number of shards ($N$) with a defined recovery threshold ($K$). A minimum of $K$ shards is required to reconstruct the symmetric key and decrypt the payload.

### 3. Shard Protection
Each shard is encrypted client-side using a passphrase designated for or by each heir.
* **Key Derivation**: The passphrase is processed using Password-Based Key Derivation Function 2 (PBKDF2) using SHA-256, a unique 16-byte random salt, and 100,000 iterations to derive a 256-bit AES key.
* **Encryption**: The key shard is encrypted with the derived key using AES-GCM 256 and a unique 12-byte IV.
* **Zero-Knowledge Storage**: The backend stores only the encrypted shard, the salt, and the IV. It does not store the passphrase or the unencrypted shard.

---

## Features

* **Biometric Authentication**: Utilizes WebAuthn (biometric logins such as Touch ID or Windows Hello) via the `@simplewebauthn` library to verify the identity of the owner.
* **Zero-Knowledge Storage**: Neither the host server nor the cloud providers can view the file contents or access the decryption keys.
* **Passphrase-Protected Shards**: Designated heirs must provide their unique passphrase to retrieve and decrypt their respective key shards.
* **Flexible Infrastructure**: Supports local filesystem storage and local JSON-based databases for development, alongside AWS (S3, DynamoDB, and SES) for production.
* **Automated Warning and Release**: Features a simulated cron scheduler that increments missed check-ins, sends warning emails to the owner, and dispatches recovery links to heirs.

---

## API Endpoints

The backend exposes the following API routes:

### Authentication Endpoints
* `GET /api/auth/register/options`: Generates WebAuthn registration options for a new email.
* `POST /api/auth/register/verify`: Verifies the WebAuthn registration credentials and registers the user.
* `GET /api/auth/login/options`: Generates WebAuthn authentication options for user check-in.
* `POST /api/auth/login/verify`: Verifies the authentication credentials and updates the last check-in timestamp.

### Vault Configuration Endpoints
* `POST /api/vault/setup`: Configures the switch metadata, including filenames, file sizes, salts, IVs, and encrypted shards.
* `GET /api/vault/status`: Returns the current configuration status, last check-in timestamp, and missed check-ins count.
* `POST /api/vault/toggle-active`: Toggles the active or paused state of the switch.

### File Upload and Download Endpoints
* `GET /api/vault/presigned-upload`: Returns a pre-signed URL to upload the encrypted payload directly to storage.
* `POST /api/vault/upload`: Accepts raw binary uploads when running in local development mode.
* `GET /api/vault/presigned-download`: Returns a pre-signed URL to download the encrypted payload (accessible to heirs only after activation).
* `GET /api/vault/download/:filename`: Accepts download requests and streams the binary payload to verified heirs (local development mode).

### Heir Recovery Endpoints
* `GET /api/vault/recover-info`: Allows verified heirs to fetch their designated encrypted key shard and salt after the switch is activated.

### Cron Scheduler Endpoint
* `POST /api/cron/trigger`: Simulates a periodic cron trigger (such as an AWS Lambda event). It checks all switches, increments missed check-in counters, sends warnings, and notifies heirs if a switch status changes to "activated".

---

## Directory Structure

```
.
├── backend
│   ├── src
│   │   ├── services
│   │   │   ├── db.ts          # Local JSON database and AWS DynamoDB implementations
│   │   │   ├── email.ts       # Local email logger and AWS SES implementations
│   │   │   └── storage.ts     # Local filesystem and AWS S3 storage implementations
│   │   ├── server.ts          # Main Express server and route controllers
│   │   └── types.ts           # Shared TypeScript interfaces
│   ├── package.json
│   └── tsconfig.json
├── frontend
│   ├── public
│   ├── src
│   │   ├── assets
│   │   ├── utils
│   │   │   ├── crypto.ts      # Cryptographic helpers (AES-GCM, PBKDF2, SSSS)
│   │   │   └── secrets.ts     # Shamir's Secret Sharing utility functions
│   │   ├── App.tsx            # Main React UI implementation
│   │   ├── index.css          # Tailwind CSS global styles
│   │   └── main.tsx
│   ├── package.json
│   └── vite.config.ts
└── README.md                  # System documentation
```

---

## Getting Started

### Backend Configuration

1. Navigate to the backend directory:
   ```bash
   cd backend
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Set up environment variables. Create a `.env` file in the backend root directory. To run in local development mode, configure the following variables:
   ```env
   PORT=3001
   USE_AWS=false
   ```
   To run in AWS mode, configure the following variables:
   ```env
   PORT=3001
   USE_AWS=true
   AWS_REGION=us-east-1
   S3_BUCKET_NAME=your-s3-bucket-name
   DYNAMODB_TABLE_NAME=your-dynamodb-table-name
   SES_SENDER_EMAIL=your-verified-ses-email@example.com
   ```
4. Start the backend server:
   ```bash
   npm run dev
   ```
   The backend server will run on `http://localhost:3001`.

### Frontend Configuration

1. Navigate to the frontend directory:
   ```bash
   cd ../frontend
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Start the development server:
   ```bash
   npm run dev
   ```
   The frontend application will run on `http://localhost:5174`.

---

## Simulating the Switch Activation

To test the automated release workflow without waiting for the 30-day thresholds:

1. Setup the switch and upload the encrypted file via the frontend UI.
2. Trigger the mock cron scheduler by sending a POST request to the backend with the `forceTimeout` parameter set to true:
   ```bash
   curl -X POST http://localhost:3001/api/cron/trigger -H "Content-Type: application/json" -d "{\"forceTimeout\": true}"
   ```
3. Send this request multiple times.
   * **First check-in miss**: The switch status changes to "warning".
   * **Second check-in miss**: The switch status changes to "urgent" and an email notification is written to `backend/emails.log`.
   * **Third check-in miss**: The switch status changes to "activated". Email notifications containing individual recovery links and encrypted shards are dispatched to the designated heirs (recorded in `backend/emails.log`).
4. Copy a recovery link from the emails log file and open it in your browser to access the heir recovery portal. Enter the passphrase for that heir to decrypt their shard, then combine the required number of shards to decrypt the vault file.
