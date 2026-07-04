import express from 'express';
import cors from 'cors';
import { dbService } from './services/db';
import { storageService } from './services/storage';
import { emailService } from './services/email';
import { User, Heir } from './types';
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from '@simplewebauthn/server';

const app = express();
const PORT = process.env.PORT || 3001;

// WebAuthn settings
const RP_NAME = 'Secure Dead-Man Switch';
const RP_ID = 'localhost';
const ORIGIN = 'http://localhost:5174'; // React client port

app.use(cors({ origin: ORIGIN, credentials: true }));
app.use(express.json());

// Helper to determine switch status
function updateSwitchStatus(user: User): 'secure' | 'warning' | 'urgent' | 'activated' {
  if (!user.switch || !user.switch.isActive) return 'secure';
  
  if (user.switch.missedCheckIns >= 3) {
    return 'activated';
  } else if (user.switch.missedCheckIns === 2) {
    return 'urgent';
  } else if (user.switch.missedCheckIns === 1) {
    return 'warning';
  }
  return 'secure';
}

// ----------------------------------------------------
// WebAuthn Registration Endpoints
// ----------------------------------------------------
app.get('/api/auth/register/options', async (req, res) => {
  const { email } = req.query;
  if (!email || typeof email !== 'string') {
    return res.status(400).json({ error: 'Email parameter is required.' });
  }

  try {
    let user = await dbService.getUser(email);
    if (!user) {
      user = { email, credentials: [] };
      await dbService.saveUser(user);
    }

    const options = await generateRegistrationOptions({
      rpName: RP_NAME,
      rpID: RP_ID,
      userName: email,
      userID: Buffer.from(email),
      attestationType: 'none',
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: 'required',
      },
      // Exclude already registered credentials
      excludeCredentials: user.credentials.map((cred) => ({
        id: cred.credentialID,
        type: 'public-key',
      })),
    });

    user.currentChallenge = options.challenge;
    await dbService.saveUser(user);

    return res.json(options);
  } catch (err: any) {
    console.error('Registration options error:', err);
    return res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/register/verify', async (req, res) => {
  const { email, credential } = req.body;
  if (!email || !credential) {
    return res.status(400).json({ error: 'Email and credential payload required.' });
  }

  try {
    const user = await dbService.getUser(email);
    if (!user || !user.currentChallenge) {
      return res.status(400).json({ error: 'Registration session not found.' });
    }

    const verification = await verifyRegistrationResponse({
      response: credential,
      expectedChallenge: user.currentChallenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
    });

    if (verification.verified && verification.registrationInfo) {
      const regInfo = verification.registrationInfo as any;
      const credential = regInfo.credential || regInfo;
      
      const credentialID = credential.id || regInfo.credentialID;
      const credentialPublicKey = credential.publicKey || regInfo.credentialPublicKey;
      const counter = credential.counter !== undefined ? credential.counter : regInfo.counter;
      
      user.credentials.push({
        credentialID: typeof credentialID === 'string' ? credentialID : Buffer.from(credentialID).toString('base64url'),
        publicKey: typeof credentialPublicKey === 'string' ? credentialPublicKey : Buffer.from(credentialPublicKey).toString('base64url'),
        counter,
      });

      user.currentChallenge = undefined; // clear challenge
      await dbService.saveUser(user);

      return res.json({ verified: true });
    } else {
      return res.status(400).json({ error: 'Verification failed' });
    }
  } catch (err: any) {
    console.error('Registration verification error:', err);
    return res.status(500).json({ error: err.message });
  }
});

// ----------------------------------------------------
// WebAuthn Login / Check-In Endpoints
// ----------------------------------------------------
app.get('/api/auth/login/options', async (req, res) => {
  const { email } = req.query;
  if (!email || typeof email !== 'string') {
    return res.status(400).json({ error: 'Email parameter is required.' });
  }

  try {
    const user = await dbService.getUser(email);
    if (!user || user.credentials.length === 0) {
      return res.status(404).json({ error: 'No biometric credentials registered for this email.' });
    }

    const options = await generateAuthenticationOptions({
      rpID: RP_ID,
      allowCredentials: user.credentials.map((cred) => ({
        id: cred.credentialID,
        type: 'public-key',
        transports: cred.transports,
      })),
      userVerification: 'required',
    });

    user.currentChallenge = options.challenge;
    await dbService.saveUser(user);

    return res.json(options);
  } catch (err: any) {
    console.error('Login options error:', err);
    return res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/login/verify', async (req, res) => {
  const { email, credential } = req.body;
  if (!email || !credential) {
    return res.status(400).json({ error: 'Email and credential payload required.' });
  }

  try {
    const user = await dbService.getUser(email);
    if (!user || !user.currentChallenge) {
      return res.status(400).json({ error: 'Authentication session not found.' });
    }

    const dbCred = user.credentials.find(
      (c) => c.credentialID === credential.id
    );

    if (!dbCred) {
      return res.status(404).json({ error: 'Credential not found for this user.' });
    }

    const verification = await verifyAuthenticationResponse({
      response: credential,
      expectedChallenge: user.currentChallenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      credential: {
        id: dbCred.credentialID,
        publicKey: Buffer.from(dbCred.publicKey, 'base64url'),
        counter: dbCred.counter,
      },
    });

    if (verification.verified && verification.authenticationInfo) {
      dbCred.counter = verification.authenticationInfo.newCounter;
      user.currentChallenge = undefined;

      // Update Switch check-in status on successful biometric verification
      if (user.switch) {
        user.switch.lastCheckIn = Date.now();
        user.switch.missedCheckIns = 0;
        user.switch.status = 'secure';
      }

      await dbService.saveUser(user);
      return res.json({ verified: true });
    } else {
      return res.status(400).json({ error: 'Biometric verification failed.' });
    }
  } catch (err: any) {
    console.error('Login verification error:', err);
    return res.status(500).json({ error: err.message });
  }
});

// ----------------------------------------------------
// Switch Vault Setup & Status Endpoints
// ----------------------------------------------------
app.post('/api/vault/setup', async (req, res) => {
  const { email, filename, mimeType, fileIv, fileSize, heirs } = req.body;
  if (!email || !filename || !fileIv || !fileSize || !heirs || heirs.length < 2) {
    return res.status(400).json({ error: 'Invalid switch configuration. At least 2 heirs required.' });
  }

  try {
    const user = await dbService.getUser(email);
    if (!user) {
      return res.status(404).json({ error: 'User not found. Register biometrics first.' });
    }

    user.switch = {
      isActive: true,
      filename,
      mimeType,
      fileIv,
      fileSize,
      lastCheckIn: Date.now(),
      missedCheckIns: 0,
      status: 'secure',
    };

    user.heirs = heirs.map((h: any) => ({
      email: h.email,
      nickname: h.nickname,
      encryptedShard: h.encryptedShard,
      salt: h.salt,
      iv: h.iv,
    }));

    await dbService.saveUser(user);
    return res.json({ success: true, message: 'Switch configured. Proceed to upload encrypted file.' });
  } catch (err: any) {
    console.error('Vault setup error:', err);
    return res.status(500).json({ error: err.message });
  }
});

// GET pre-signed URL for client direct S3 upload
app.get('/api/vault/presigned-upload', async (req, res) => {
  const { email, filename } = req.query;
  if (!email || !filename || typeof email !== 'string' || typeof filename !== 'string') {
    return res.status(400).json({ error: 'email and filename parameters are required.' });
  }

  try {
    const user = await dbService.getUser(email);
    if (!user || !user.switch) {
      return res.status(400).json({ error: 'Switch must be configured first.' });
    }

    let uploadUrl = await storageService.getPresignedUploadUrl(filename);
    
    // Inject email query parameter if mock storage
    if (process.env.USE_AWS !== 'true') {
      uploadUrl = `${ORIGIN.replace('5174', '3001')}/api/vault/upload?email=${encodeURIComponent(email)}`;
    }

    return res.json({ uploadUrl });
  } catch (err: any) {
    console.error('Presigned upload error:', err);
    return res.status(500).json({ error: err.message });
  }
});

// GET pre-signed URL for client direct S3 download (only if activated)
app.get('/api/vault/presigned-download', async (req, res) => {
  const { ownerEmail, heirEmail } = req.query;
  if (!ownerEmail || !heirEmail || typeof ownerEmail !== 'string' || typeof heirEmail !== 'string') {
    return res.status(400).json({ error: 'ownerEmail and heirEmail parameters are required.' });
  }

  try {
    const user = await dbService.getUser(ownerEmail);
    if (!user || !user.switch || !user.heirs) {
      return res.status(404).json({ error: 'Dead-man switch not found.' });
    }

    user.switch.status = updateSwitchStatus(user);
    await dbService.saveUser(user);

    if (user.switch.status !== 'activated') {
      return res.status(403).json({ error: 'Switch has not been triggered.' });
    }

    const isHeir = user.heirs.some(h => h.email.toLowerCase() === heirEmail.toLowerCase());
    if (!isHeir) {
      return res.status(403).json({ error: 'Access denied.' });
    }

    const filename = user.switch.encryptedFileKey || `${user.email}_encrypted_payload.bin`;
    let downloadUrl = await storageService.getPresignedDownloadUrl(filename);

    if (process.env.USE_AWS !== 'true') {
      downloadUrl = `${ORIGIN.replace('5174', '3001')}/api/vault/download/${filename}?heirEmail=${encodeURIComponent(heirEmail)}`;
    }

    return res.json({ downloadUrl });
  } catch (err: any) {
    console.error('Presigned download error:', err);
    return res.status(500).json({ error: err.message });
  }
});

// POST toggle switch active/paused state
app.post('/api/vault/toggle-active', async (req, res) => {
  const { email, isActive } = req.body;
  if (!email || isActive === undefined) {
    return res.status(400).json({ error: 'email and isActive are required.' });
  }

  try {
    const user = await dbService.getUser(email);
    if (!user || !user.switch) {
      return res.status(404).json({ error: 'Switch not configured.' });
    }

    user.switch.isActive = isActive;
    if (isActive) {
      // Reset counters when resumed
      user.switch.lastCheckIn = Date.now();
      user.switch.missedCheckIns = 0;
      user.switch.status = 'secure';
    }

    await dbService.saveUser(user);
    return res.json({ success: true, isActive: user.switch.isActive });
  } catch (err: any) {
    console.error('Toggle active error:', err);
    return res.status(500).json({ error: err.message });
  }
});

// Binary upload of the encrypted payload
app.post('/api/vault/upload', express.raw({ limit: '100mb' }), async (req, res) => {
  const { email } = req.query;
  if (!email || typeof email !== 'string') {
    return res.status(400).json({ error: 'Email parameter is required.' });
  }

  try {
    const user = await dbService.getUser(email);
    if (!user || !user.switch) {
      return res.status(400).json({ error: 'Switch must be set up before uploading file.' });
    }

    if (!Buffer.isBuffer(req.body) || req.body.length === 0) {
      return res.status(400).json({ error: 'Empty file payload.' });
    }

    const filename = `${user.email}_encrypted_payload.bin`;
    await storageService.saveFile(filename, req.body);

    user.switch.encryptedFileKey = filename;
    await dbService.saveUser(user);

    return res.json({ success: true, filename });
  } catch (err: any) {
    console.error('Vault upload error:', err);
    return res.status(500).json({ error: err.message });
  }
});

app.get('/api/vault/status', async (req, res) => {
  const { email } = req.query;
  if (!email || typeof email !== 'string') {
    return res.status(400).json({ error: 'Email parameter is required.' });
  }

  try {
    const user = await dbService.getUser(email);
    if (!user) {
      return res.status(404).json({ error: 'User not found.' });
    }

    if (!user.switch) {
      return res.json({ configured: false });
    }

    // Refresh active status
    user.switch.status = updateSwitchStatus(user);
    await dbService.saveUser(user);

    return res.json({
      configured: true,
      isActive: user.switch.isActive,
      filename: user.switch.filename,
      mimeType: user.switch.mimeType,
      fileSize: user.switch.fileSize,
      lastCheckIn: user.switch.lastCheckIn,
      missedCheckIns: user.switch.missedCheckIns,
      status: user.switch.status,
    });
  } catch (err: any) {
    console.error('Vault status error:', err);
    return res.status(500).json({ error: err.message });
  }
});

// ----------------------------------------------------
// Heir Recovery Portal Endpoints
// ----------------------------------------------------

// Endpoint to fetch switch config for heirs (so they see it exists)
app.get('/api/vault/recover-info', async (req, res) => {
  const { ownerEmail, heirEmail } = req.query;
  if (!ownerEmail || !heirEmail || typeof ownerEmail !== 'string' || typeof heirEmail !== 'string') {
    return res.status(400).json({ error: 'ownerEmail and heirEmail required.' });
  }

  try {
    const user = await dbService.getUser(ownerEmail);
    if (!user || !user.switch || !user.heirs) {
      return res.status(404).json({ error: 'Dead-man switch not found.' });
    }

    // Update status check
    user.switch.status = updateSwitchStatus(user);
    await dbService.saveUser(user);

    // CRITICAL: Shards are ONLY available if status is 'activated' (missed 3 check-ins)
    if (user.switch.status !== 'activated') {
      return res.status(403).json({
        error: 'Access Denied. The switch has not been triggered. The user is still active.',
        status: user.switch.status,
        missedCheckIns: user.switch.missedCheckIns
      });
    }

    const heir = user.heirs.find(h => h.email.toLowerCase() === heirEmail.toLowerCase());
    if (!heir) {
      return res.status(404).json({ error: 'You are not a designated heir for this switch.' });
    }

    return res.json({
      filename: user.switch.filename,
      mimeType: user.switch.mimeType,
      fileIv: user.switch.fileIv,
      heir: {
        email: heir.email,
        nickname: heir.nickname,
        encryptedShard: heir.encryptedShard,
        salt: heir.salt,
        iv: heir.iv,
      }
    });
  } catch (err: any) {
    console.error('Recover info error:', err);
    return res.status(500).json({ error: err.message });
  }
});

// Download the actual encrypted payload, only allowed if switch is triggered
app.get('/api/vault/download/:filename', async (req, res) => {
  const { filename } = req.params;
  const { heirEmail } = req.query;

  if (!heirEmail || typeof heirEmail !== 'string') {
    return res.status(400).json({ error: 'heirEmail is required to verify access.' });
  }

  try {
    // Locate the user whose file is being requested
    const users = await dbService.getAllUsers();
    const owner = users.find(u => u.switch && u.switch.encryptedFileKey === filename);

    if (!owner || !owner.switch || !owner.heirs) {
      return res.status(404).json({ error: 'File payload not found.' });
    }

    owner.switch.status = updateSwitchStatus(owner);
    await dbService.saveUser(owner);

    if (owner.switch.status !== 'activated') {
      return res.status(403).json({ error: 'Switch has not been triggered.' });
    }

    const isHeir = owner.heirs.some(h => h.email.toLowerCase() === heirEmail.toLowerCase());
    if (!isHeir) {
      return res.status(403).json({ error: 'Access denied. You are not a designated heir.' });
    }

    const fileBuffer = await storageService.getFile(filename);
    if (!fileBuffer) {
      return res.status(404).json({ error: 'File data missing on storage server.' });
    }

    res.setHeader('Content-Type', owner.switch.mimeType || 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${owner.switch.filename}"`);
    return res.send(fileBuffer);
  } catch (err: any) {
    console.error('File download error:', err);
    return res.status(500).json({ error: err.message });
  }
});

// ----------------------------------------------------
// Cron check-in triggers (simulates Lambda scheduler)
// ----------------------------------------------------
app.post('/api/cron/trigger', async (req, res) => {
  try {
    const users = await dbService.getAllUsers();
    let triggeredCount = 0;
    let checkedCount = 0;

    for (const user of users) {
      if (!user.switch || !user.switch.isActive || user.switch.status === 'activated') {
        continue;
      }

      checkedCount++;
      const timeSinceCheckIn = Date.now() - user.switch.lastCheckIn;
      
      // Ordinarily 30 days. For easy local testing, we can also support an optional 'simulateTimeout' query param
      const timeoutThreshold = req.body.forceTimeout ? 0 : (30 * 24 * 60 * 60 * 1000);

      if (timeSinceCheckIn >= timeoutThreshold) {
        user.switch.missedCheckIns++;
        // Reset last check-in timestamp to now so it doesn't instantly compound again
        user.switch.lastCheckIn = Date.now();
        user.switch.status = updateSwitchStatus(user);

        if (user.switch.status === 'activated') {
          triggeredCount++;
          const totalHeirs = user.heirs?.length || 0;
          // Send emails to heirs
          for (const heir of user.heirs || []) {
            const recoveryLink = `${ORIGIN}/recover?ownerEmail=${encodeURIComponent(user.email)}&heirEmail=${encodeURIComponent(heir.email)}`;
            const emailBody = `
Dear ${heir.nickname},

This is an automated security transmission. 

The Dead-Man's Switch configured by ${user.email} has been ACTIVATED due to 3 consecutive missed monthly biometric check-ins.

You have been designated as one of the ${totalHeirs} heirs. To decrypt the secure files, you must coordinate with the other heirs to gather and decrypt the required threshold of key shards.

Your Recovery Link:
${recoveryLink}

Your Encrypted Key Shard:
${heir.encryptedShard}

Please coordinate with the other heirs to recombine the shards and retrieve the files.

Securely Yours,
The Dead-Man's Switch System
`;
            await emailService.sendEmail(
              heir.email,
              `[URGENT] Secure Dead-Man's Switch Release: ${user.email}`,
              emailBody
            );
          }
        } else if (user.switch.missedCheckIns === 2) {
          // URGENT warning to owner
          const warningBody = `
Dear Secure Owner,

This is an URGENT security warning.

You have missed 2 consecutive monthly biometric check-ins for your dead-man's switch configured on Aegis Switch (${user.email}).

If you miss 1 more check-in, your dead-man's switch will trigger, and the encrypted key shards will be released to your designated heirs.

Please check in immediately to reset the security timer:
${ORIGIN}

Securely Yours,
The Dead-Man's Switch System
`;
          await emailService.sendEmail(
            user.email,
            `[URGENT WARNING] Dead-Man's Switch Release Imminent!`,
            warningBody
          );
        }
        await dbService.saveUser(user);
      }
    }

    return res.json({
      success: true,
      message: `Cron completed. Checked ${checkedCount} switches. Incremented/Triggered ${triggeredCount} switches.`,
    });
  } catch (err: any) {
    console.error('Cron trigger error:', err);
    return res.status(500).json({ error: err.message });
  }
});

// Start server
app.listen(PORT, () => {
  console.log(`Backend server is running on http://localhost:${PORT}`);
});
