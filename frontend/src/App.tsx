import React, { useState, useEffect } from 'react';
import { startRegistration, startAuthentication } from '@simplewebauthn/browser';
import {
  generateSymmetricKey,
  encryptFile,
  splitKey,
  encryptShard,
  decryptShard,
  recombineShards,
  decryptFile
} from './utils/crypto';

const BACKEND_URL = 'http://localhost:3001';

interface HeirInput {
  email: string;
  nickname: string;
  passphrase: string;
}

interface SwitchStatus {
  configured: boolean;
  isActive?: boolean;
  filename?: string;
  mimeType?: string;
  fileSize?: number;
  lastCheckIn?: number;
  missedCheckIns?: number;
  status?: 'secure' | 'warning' | 'urgent' | 'activated';
}

function App() {
  // Navigation & URL routing
  const [view, setView] = useState<'welcome' | 'dashboard' | 'setup' | 'recover'>('welcome');
  const [userEmail, setUserEmail] = useState('');
  
  // Registration / Logged In state
  const [, setIsRegistered] = useState(false);
  const [isLoggedIn, setIsLoggedIn] = useState(false);
  const [authError, setAuthError] = useState('');
  const [infoMessage, setInfoMessage] = useState('');

  // Switch status
  const [switchStatus, setSwitchStatus] = useState<SwitchStatus | null>(null);

  // Setup Switch State
  const [setupNumHeirs, setSetupNumHeirs] = useState(5);
  const [setupThreshold, setSetupThreshold] = useState(3);
  const [setupHeirs, setSetupHeirs] = useState<HeirInput[]>(
    Array.from({ length: 5 }, (_, i) => ({ email: '', nickname: `Heir ${i + 1}`, passphrase: '' }))
  );
  const [setupFile, setSetupFile] = useState<File | null>(null);
  const [encrypting, setEncrypting] = useState(false);
  const [shardsGenerated, setShardsGenerated] = useState<string[]>([]);
  const [stepMessage, setStepMessage] = useState('');

  // Recovery State
  const [recoverOwnerEmail, setRecoverOwnerEmail] = useState('');
  const [recoverHeirEmail, setRecoverHeirEmail] = useState('');
  const [recoverPassphrase, setRecoverPassphrase] = useState('');
  
  const [recoveryHeirInfo, setRecoveryHeirInfo] = useState<any | null>(null);
  const [decryptedShard, setDecryptedShard] = useState('');
  
  // Gathering shards for recombination (dynamic list)
  const [recoveryShards, setRecoveryShards] = useState<string[]>(['', '', '']);
  const [decryptionError, setDecryptionError] = useState('');
  const [decryptedFileUrl, setDecryptedFileUrl] = useState<string | null>(null);
  const [decryptedFileName, setDecryptedFileName] = useState('');

  // Dev Sim triggers
  const [cronRunning, setCronRunning] = useState(false);

  // Check URL parameters for recovery link
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const owner = params.get('ownerEmail');
    const heir = params.get('heirEmail');
    if (owner && heir) {
      setRecoverOwnerEmail(owner);
      setRecoverHeirEmail(heir);
      setView('recover');
      fetchRecoveryInfo(owner, heir);
    }
  }, []);

  // Fetch status if email is already set and logged in
  useEffect(() => {
    if (isLoggedIn && userEmail) {
      fetchSwitchStatus();
    }
  }, [isLoggedIn, userEmail]);

  // ----------------------------------------------------
  // Backend Operations
  // ----------------------------------------------------
  const fetchSwitchStatus = async () => {
    try {
      const resp = await fetch(`${BACKEND_URL}/api/vault/status?email=${encodeURIComponent(userEmail)}`);
      if (resp.ok) {
        const data = await resp.json();
        setSwitchStatus(data);
      }
    } catch (err) {
      console.error('Failed to fetch status:', err);
    }
  };

  const registerBiometrics = async () => {
    setAuthError('');
    setInfoMessage('');
    if (!userEmail) {
      setAuthError('Please enter an email address.');
      return;
    }

    try {
      // 1. Get options
      const optResp = await fetch(`${BACKEND_URL}/api/auth/register/options?email=${encodeURIComponent(userEmail)}`);
      if (!optResp.ok) throw new Error(await optResp.text());
      const options = await optResp.json();

      // 2. Browser authentication prompt
      const credential = await startRegistration(options);

      // 3. Verify on server
      const verResp = await fetch(`${BACKEND_URL}/api/auth/register/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: userEmail, credential }),
      });

      if (!verResp.ok) throw new Error(await verResp.text());
      const verResult = await verResp.json();

      if (verResult.verified) {
        setInfoMessage('Biometrics registered successfully! You can now log in / check in.');
        setIsRegistered(true);
      }
    } catch (err: any) {
      console.error(err);
      setAuthError(err.message || 'Registration failed.');
    }
  };

  const loginOrCheckIn = async () => {
    setAuthError('');
    setInfoMessage('');
    if (!userEmail) {
      setAuthError('Please enter an email address.');
      return;
    }

    try {
      // 1. Get options
      const optResp = await fetch(`${BACKEND_URL}/api/auth/login/options?email=${encodeURIComponent(userEmail)}`);
      if (!optResp.ok) throw new Error(await optResp.text());
      const options = await optResp.json();

      // 2. Browser biometric assertion
      const credential = await startAuthentication(options);

      // 3. Verify on server
      const verResp = await fetch(`${BACKEND_URL}/api/auth/login/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: userEmail, credential }),
      });

      if (!verResp.ok) throw new Error(await verResp.text());
      const verResult = await verResp.json();

      if (verResult.verified) {
        setIsLoggedIn(true);
        setView('dashboard');
        setInfoMessage('Biometric Check-In Successful!');
      }
    } catch (err: any) {
      console.error(err);
      setAuthError(err.message || 'Biometric authentication failed.');
    }
  };

  const handleNumHeirsChange = (n: number) => {
    setSetupNumHeirs(n);
    setSetupHeirs((prev) => {
      const copy = [...prev];
      if (n > prev.length) {
        for (let i = prev.length; i < n; i++) {
          copy.push({ email: '', nickname: `Heir ${i + 1}`, passphrase: '' });
        }
      } else if (n < prev.length) {
        return copy.slice(0, n);
      }
      return copy;
    });
    if (setupThreshold > n) {
      setSetupThreshold(n);
    }
  };

  const toggleSwitchActive = async (isActive: boolean) => {
    try {
      const resp = await fetch(`${BACKEND_URL}/api/vault/toggle-active`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: userEmail, isActive }),
      });
      if (resp.ok) {
        fetchSwitchStatus();
      }
    } catch (err) {
      console.error('Failed to toggle active state:', err);
    }
  };
  const handleHeirChange = (idx: number, field: keyof HeirInput, value: string) => {
    const updated = [...setupHeirs];
    updated[idx] = { ...updated[idx], [field]: value };
    setSetupHeirs(updated);
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      setSetupFile(e.target.files[0]);
    }
  };

  // ----------------------------------------------------
  // Vault Setup (Client Encryption & Sharding)
  // ----------------------------------------------------
  const activateSwitch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!setupFile) {
      alert('Please select a file to secure.');
      return;
    }
    
    if (setupThreshold > setupNumHeirs) {
      alert('Threshold cannot be greater than the number of heirs.');
      return;
    }

    if (setupNumHeirs < 2) {
      alert('At least 2 heirs are required.');
      return;
    }
    
    // Check if heirs are properly completed
    for (let i = 0; i < setupNumHeirs; i++) {
      if (!setupHeirs[i].email || !setupHeirs[i].passphrase) {
        alert(`Please complete the email and passphrase for Heir ${i + 1}.`);
        return;
      }
    }

    try {
      setEncrypting(true);
      setStepMessage('Generating cryptographically secure 256-bit key...');
      const key = await generateSymmetricKey();

      setStepMessage('Encrypting file locally with AES-GCM-256...');
      const { ciphertext, ivHex } = await encryptFile(setupFile, key);

      setStepMessage(`Splitting encryption key into ${setupNumHeirs} SSS shards (Threshold = ${setupThreshold})...`);
      const shards = await splitKey(key, setupNumHeirs, setupThreshold);
      setShardsGenerated(shards);

      setStepMessage('Encrypting each shard with heir passphrases...');
      const encryptedHeirs = [];
      for (let i = 0; i < setupNumHeirs; i++) {
        const { encryptedShardHex, saltHex, ivHex: shardIvHex } = await encryptShard(
          shards[i],
          setupHeirs[i].passphrase
        );
        
        encryptedHeirs.push({
          email: setupHeirs[i].email,
          nickname: setupHeirs[i].nickname || `Heir ${i+1}`,
          encryptedShard: encryptedShardHex,
          salt: saltHex,
          iv: shardIvHex
        });
      }

      setStepMessage('Uploading switch configuration metadata...');
      const setupResp = await fetch(`${BACKEND_URL}/api/vault/setup`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: userEmail,
          filename: setupFile.name,
          mimeType: setupFile.type,
          fileIv: ivHex,
          fileSize: setupFile.size,
          heirs: encryptedHeirs
        })
      });

      if (!setupResp.ok) throw new Error(await setupResp.text());

      setStepMessage('Requesting secure storage upload authorization...');
      const urlParams = `email=${encodeURIComponent(userEmail)}&filename=${encodeURIComponent(setupFile.name)}`;
      const presignedResp = await fetch(`${BACKEND_URL}/api/vault/presigned-upload?${urlParams}`);
      if (!presignedResp.ok) throw new Error(await presignedResp.text());
      const { uploadUrl } = await presignedResp.json();

      setStepMessage('Uploading encrypted vault payload directly to secure storage...');
      const uploadMethod = uploadUrl.includes('/api/vault/upload') ? 'POST' : 'PUT';
      const uploadHeaders: Record<string, string> = {};
      if (uploadMethod === 'PUT') {
        uploadHeaders['Content-Type'] = 'application/octet-stream';
      }

      const uploadResp = await fetch(uploadUrl, {
        method: uploadMethod,
        headers: uploadHeaders,
        body: ciphertext
      });

      if (!uploadResp.ok) throw new Error('Secure file upload failed.');

      setStepMessage('Switch configured successfully!');
      setTimeout(() => {
        setEncrypting(false);
        setShardsGenerated([]);
        setView('dashboard');
        fetchSwitchStatus();
      }, 2000);

    } catch (err: any) {
      console.error(err);
      alert('Setup failed: ' + err.message);
      setEncrypting(false);
      setShardsGenerated([]);
    }
  };

  // ----------------------------------------------------
  // Heir Recovery & Recombination Flow
  // ----------------------------------------------------
  const fetchRecoveryInfo = async (owner: string, heir: string) => {
    setDecryptionError('');
    try {
      const resp = await fetch(
        `${BACKEND_URL}/api/vault/recover-info?ownerEmail=${encodeURIComponent(owner)}&heirEmail=${encodeURIComponent(heir)}`
      );
      if (!resp.ok) {
        const text = await resp.json();
        throw new Error(text.error || 'Failed to fetch recovery data.');
      }
      const data = await resp.json();
      setRecoveryHeirInfo(data);
    } catch (err: any) {
      console.error(err);
      setDecryptionError(err.message || 'Access Denied or Switch not active.');
    }
  };

  const decryptHeirShard = async () => {
    setDecryptionError('');
    if (!recoveryHeirInfo || !recoverPassphrase) {
      setDecryptionError('Please enter your passphrase.');
      return;
    }

    try {
      const decrypted = await decryptShard(
        recoveryHeirInfo.heir.encryptedShard,
        recoverPassphrase,
        recoveryHeirInfo.heir.salt,
        recoveryHeirInfo.heir.iv
      );
      setDecryptedShard(decrypted);
      
      setRecoveryShards(prev => {
        const copy = [...prev];
        const emptyIdx = copy.findIndex(s => !s.trim());
        if (emptyIdx !== -1) {
          copy[emptyIdx] = decrypted;
        } else {
          copy.push(decrypted);
        }
        return copy;
      });
    } catch (err: any) {
      console.error(err);
      setDecryptionError('Failed to decrypt shard. Check your passphrase.');
    }
  };

  const executeRecombination = async () => {
    setDecryptionError('');
    setDecryptedFileUrl(null);
    
    const inputShards = recoveryShards.map(s => s.trim()).filter(Boolean);
    if (inputShards.length < 2) {
      setDecryptionError('You must provide at least 2 decrypted shards.');
      return;
    }

    try {
      // 1. Recombine shards locally
      const recoveredKeyHex = recombineShards(inputShards);

      // 2. Fetch the secure download url
      const params = `ownerEmail=${encodeURIComponent(recoverOwnerEmail)}&heirEmail=${encodeURIComponent(recoverHeirEmail)}`;
      const dlUrlResp = await fetch(`${BACKEND_URL}/api/vault/presigned-download?${params}`);
      if (!dlUrlResp.ok) {
        const errJson = await dlUrlResp.json();
        throw new Error(errJson.error || 'Failed to fetch secure download link.');
      }
      const { downloadUrl } = await dlUrlResp.json();

      // 3. Download the ciphertext payload
      const fileResp = await fetch(downloadUrl);
      if (!fileResp.ok) {
        throw new Error('Failed to download encrypted file payload from secure storage.');
      }

      const encryptedBuffer = await fileResp.arrayBuffer();

      // 4. Decrypt file
      const decryptedBuffer = await decryptFile(
        encryptedBuffer,
        recoveryHeirInfo.fileIv,
        recoveredKeyHex
      );

      // 5. Create local download link
      const blob = new Blob([decryptedBuffer], { type: recoveryHeirInfo.mimeType || 'application/octet-stream' });
      const url = URL.createObjectURL(blob);
      setDecryptedFileUrl(url);
      setDecryptedFileName(recoveryHeirInfo.filename);

    } catch (err: any) {
      console.error(err);
      setDecryptionError('Decryption failed. The shards combined may be invalid, insufficient, or corrupted.');
    }
  };

  // ----------------------------------------------------
  // Dev simulations (triggers Cron locally)
  // ----------------------------------------------------
  const triggerDevCron = async (forceTimeout: boolean) => {
    setCronRunning(true);
    try {
      const resp = await fetch(`${BACKEND_URL}/api/cron/trigger`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ forceTimeout }),
      });
      if (resp.ok) {
        const result = await resp.json();
        alert(result.message);
        if (isLoggedIn) {
          fetchSwitchStatus();
        }
      }
    } catch (err) {
      console.error(err);
      alert('Failed to trigger cron simulation.');
    } finally {
      setCronRunning(false);
    }
  };

  // ----------------------------------------------------
  // Renders
  // ----------------------------------------------------
  return (
    <div className="app-container">
      <header className="header-brand">
        <div>
          <h1 className="brand-title">Ægis Switch</h1>
          <p style={{ fontSize: '0.9rem', color: 'var(--text-secondary)' }}>
            Biometric-Gated Secure Dead-Man's Switch
          </p>
        </div>
        <div style={{ display: 'flex', gap: '12px' }}>
          <button className="btn btn-secondary" onClick={() => setView(isLoggedIn ? 'dashboard' : 'welcome')}>
            Dashboard
          </button>
          <button className="btn btn-secondary" onClick={() => setView('recover')}>
            Recovery Portal
          </button>
          {isLoggedIn && (
            <button className="btn btn-danger" onClick={() => { setIsLoggedIn(false); setView('welcome'); }}>
              Logout
            </button>
          )}
        </div>
      </header>

      {/* Dev Sim Bar */}
      <div className="glass-panel" style={{ padding: '12px 20px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderColor: 'rgba(245, 158, 11, 0.3)' }}>
        <span style={{ color: 'var(--warning-amber)', fontSize: '0.9rem', fontWeight: 600 }}>
          ⚠️ Developer Simulation Panel
        </span>
        <div style={{ display: 'flex', gap: '8px' }}>
          <button className="btn" style={{ padding: '5px 12px', fontSize: '0.8rem' }} onClick={() => triggerDevCron(false)} disabled={cronRunning}>
            Run Daily Cron
          </button>
          <button className="btn btn-danger" style={{ padding: '5px 12px', fontSize: '0.8rem' }} onClick={() => triggerDevCron(true)} disabled={cronRunning}>
            Simulate 3 Missed Check-Ins (Trigger Switch)
          </button>
        </div>
      </div>

      {view === 'welcome' && (
        <main className="welcome-layout">
          <div>
            <h2 style={{ fontSize: '2.5rem', marginBottom: '20px', lineHeight: '1.2' }}>secure succession planning.</h2>
            <p style={{ color: 'var(--text-secondary)', fontSize: '1.1rem', lineHeight: '1.6' }}>
              encrypt sensitive records locally. shard keys mathematically using Shamir's Secret Sharing. keep the vault secure with monthly biometric check-ins. if you go missing, your heirs reconstruct the keys.
            </p>
          </div>

          <div>
            <div className="form-group">
              <label className="form-label">secure owner email</label>
              <input
                type="email"
                className="form-input"
                placeholder="you@domain.com"
                value={userEmail}
                onChange={(e) => setUserEmail(e.target.value)}
              />
            </div>

            {authError && <div style={{ color: 'var(--danger-red)', marginBottom: '16px', fontSize: '0.9rem' }}>{authError}</div>}
            {infoMessage && <div style={{ color: 'var(--text-primary)', marginBottom: '16px', fontSize: '0.9rem' }}>{infoMessage}</div>}

            <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
              <button className="btn btn-primary" onClick={loginOrCheckIn}>
                check-in / login with biometrics
              </button>
              <button className="btn btn-secondary" onClick={registerBiometrics}>
                register biometric credential
              </button>
            </div>
          </div>
        </main>
      )}

      {view === 'dashboard' && (
        <main className="grid-dashboard">
          {/* Timeline / Status */}
          <section className="glass-panel">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '24px' }}>
              <h3>Switch Security Status</h3>
              {switchStatus?.configured ? (
                <span className={`status-badge ${switchStatus.status}`}>
                  {switchStatus.status}
                </span>
              ) : (
                <span className="status-badge" style={{ background: 'rgba(255,255,255,0.05)', color: 'var(--text-secondary)' }}>
                  Unconfigured
                </span>
              )}
            </div>

            {switchStatus?.configured ? (
              <div>
                <div style={{ marginBottom: '20px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '8px' }}>
                    <span style={{ color: 'var(--text-secondary)' }}>Missed Check-ins:</span>
                    <span style={{ fontWeight: 600 }}>{switchStatus.missedCheckIns} / 3</span>
                  </div>
                  <div style={{ height: '8px', background: 'rgba(255,255,255,0.1)', borderRadius: '4px', overflow: 'hidden' }}>
                    <div
                      style={{
                        height: '100%',
                        width: `${((switchStatus.missedCheckIns || 0) / 3) * 100}%`,
                        background: (switchStatus.missedCheckIns || 0) >= 2 ? 'var(--danger-crimson)' : 'var(--warning-amber)',
                        transition: 'width 0.3s ease'
                      }}
                    />
                  </div>
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: '12px', fontSize: '0.95rem' }}>
                  <p>
                    <span style={{ color: 'var(--text-secondary)' }}>Last Authenticated: </span>
                    {new Date(switchStatus.lastCheckIn || 0).toLocaleString()}
                  </p>
                  <p>
                    <span style={{ color: 'var(--text-secondary)' }}>Secured File: </span>
                    {switchStatus.filename} ({Math.round((switchStatus.fileSize || 0) / 1024)} KB)
                  </p>
                </div>

                <div style={{ marginTop: '20px', padding: '12px 16px', background: 'rgba(255,255,255,0.03)', border: '1px solid var(--panel-border)', borderRadius: '8px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <div>
                    <h4 style={{ margin: 0, fontSize: '0.95rem' }}>Switch Protection Status</h4>
                    <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                      {switchStatus.isActive ? 'Active - Monthly check-ins required' : 'Paused - Security timer stopped'}
                    </span>
                  </div>
                  <button
                    className={`btn ${switchStatus.isActive ? 'btn-danger' : 'btn-primary'}`}
                    style={{ padding: '6px 14px', fontSize: '0.85rem' }}
                    onClick={() => toggleSwitchActive(!switchStatus.isActive)}
                  >
                    {switchStatus.isActive ? 'Pause Switch' : 'Resume Switch'}
                  </button>
                </div>
              </div>
            ) : (
              <div style={{ textAlign: 'center', padding: '40px 0' }}>
                <p style={{ color: 'var(--text-secondary)', marginBottom: '20px' }}>
                  You have not set up a dead-man's switch yet.
                </p>
                <button className="btn btn-primary" onClick={() => setView('setup')}>
                  Configure New Switch
                </button>
              </div>
            )}
          </section>

          {/* Biometric Pulse button */}
          <section className="glass-panel" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'center' }}>
            <div className="biometric-button-container">
              <div className="biometric-ring" onClick={loginOrCheckIn}>
                <span className="biometric-icon">🔑</span>
              </div>
              <h4 style={{ marginTop: '20px', marginBottom: '8px' }}>Biometric Vital Check-In</h4>
              <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', textAlign: 'center', maxWidth: '300px' }}>
                Trigger TouchID/FaceID to register your monthly check-in and reset the security clock.
              </p>
              
              {switchStatus?.configured && (
                <button className="btn btn-secondary" style={{ marginTop: '16px', fontSize: '0.85rem' }} onClick={registerBiometrics}>
                  Add Backup Biometric Key
                </button>
              )}
            </div>
          </section>

          {switchStatus?.configured && (
            <div className="grid-full-width glass-panel" style={{ textAlign: 'center' }}>
              <p style={{ color: 'var(--text-secondary)', marginBottom: '16px' }}>
                Need to change your configurations or secure a different file?
              </p>
              <button className="btn btn-secondary" onClick={() => setView('setup')}>
                Reconfigure Dead-Man's Switch
              </button>
            </div>
          )}
        </main>
      )}

      {view === 'setup' && (
        <main className="glass-panel">
          <h2 style={{ marginBottom: '24px' }}>Configure Dead-Man's Switch</h2>
          
          {encrypting ? (
            <div style={{ padding: '40px 0', textAlign: 'center' }}>
              <div className="biometric-ring active" style={{ margin: '0 auto 20px auto' }}>
                <span className="biometric-icon">⚙️</span>
              </div>
              <h3>{stepMessage}</h3>
              
              {shardsGenerated.length > 0 && (
                <div className="shard-visualizer">
                  <div className="node-shard active">S1</div>
                  <div className="node-shard active">S2</div>
                  <div className="node-center">Key</div>
                  <div className="node-shard active">S4</div>
                  <div className="node-shard active">S5</div>
                </div>
              )}
            </div>
          ) : (
            <form onSubmit={activateSwitch}>
              {/* Dynamic SSS threshold config */}
              <div className="glass-panel" style={{ background: 'rgba(0,0,0,0.15)', padding: '16px', marginBottom: '24px', display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px' }}>
                <div>
                  <label className="form-label">Number of Heirs (N)</label>
                  <select
                    className="form-input"
                    value={setupNumHeirs}
                    onChange={(e) => handleNumHeirsChange(parseInt(e.target.value))}
                  >
                    {[2, 3, 4, 5, 6, 7, 8, 9, 10].map(val => (
                      <option key={val} value={val}>{val} Heirs</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="form-label">Required Threshold to Decrypt (T)</label>
                  <select
                    className="form-input"
                    value={setupThreshold}
                    onChange={(e) => setSetupThreshold(parseInt(e.target.value))}
                  >
                    {Array.from({ length: setupNumHeirs - 1 }, (_, i) => i + 2).map(val => (
                      <option key={val} value={val}>{val} of {setupNumHeirs} Shards</option>
                    ))}
                  </select>
                </div>
              </div>

              {/* File Upload */}
              <div className="form-group">
                <label className="form-label">Symmetric File Vault (Upload payload to secure)</label>
                <div className="upload-dropzone" onClick={() => document.getElementById('vault-file')?.click()}>
                  <span style={{ fontSize: '2rem', display: 'block', marginBottom: '8px' }}>📁</span>
                  {setupFile ? (
                    <div>
                      <strong style={{ color: 'var(--accent-teal)' }}>{setupFile.name}</strong>
                      <span style={{ display: 'block', fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                        ({Math.round(setupFile.size / 1024)} KB) - Click to replace
                      </span>
                    </div>
                  ) : (
                    <span>Drag and drop a file or click to browse</span>
                  )}
                  <input
                    id="vault-file"
                    type="file"
                    style={{ display: 'none' }}
                    onChange={handleFileChange}
                  />
                </div>
              </div>

              {/* Heirs config */}
              <h3 style={{ margin: '24px 0 16px 0', borderBottom: '1px solid var(--panel-border)', paddingBottom: '8px' }}>
                Designated Heirs ({setupNumHeirs} configured, threshold = {setupThreshold})
              </h3>
              
              <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
                {setupHeirs.map((heir, idx) => (
                  <div key={idx} className="glass-panel" style={{ background: 'rgba(0,0,0,0.15)', padding: '16px' }}>
                    <h4 style={{ color: 'var(--accent-teal)', marginBottom: '12px' }}>Heir {idx + 1}</h4>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '12px' }}>
                      <div>
                        <label className="form-label">Nickname</label>
                        <input
                          type="text"
                          className="form-input"
                          value={heir.nickname}
                          onChange={(e) => handleHeirChange(idx, 'nickname', e.target.value)}
                          placeholder="e.g. Spouse"
                        />
                      </div>
                      <div>
                        <label className="form-label">Email Address</label>
                        <input
                          type="email"
                          className="form-input"
                          value={heir.email}
                          onChange={(e) => handleHeirChange(idx, 'email', e.target.value)}
                          placeholder="heir@domain.com"
                          required
                        />
                      </div>
                      <div>
                        <label className="form-label">Decryption Password (Secret)</label>
                        <input
                          type="password"
                          className="form-input"
                          value={heir.passphrase}
                          onChange={(e) => handleHeirChange(idx, 'passphrase', e.target.value)}
                          placeholder="Strong shared secret"
                          required
                        />
                      </div>
                    </div>
                  </div>
                ))}
              </div>

              <div style={{ display: 'flex', gap: '12px', marginTop: '30px' }}>
                <button type="submit" className="btn btn-primary">
                  Activate Switch
                </button>
                <button type="button" className="btn btn-secondary" onClick={() => setView('dashboard')}>
                  Cancel
                </button>
              </div>
            </form>
          )}
        </main>
      )}

      {view === 'recover' && (
        <main className="glass-panel">
          <h2 style={{ marginBottom: '16px' }}>Heir Recovery Portal</h2>
          <p style={{ color: 'var(--text-secondary)', marginBottom: '24px', fontSize: '0.95rem' }}>
            If a switch has been activated due to inactivity, heirs can paste their recovery parameters and secrets to decrypt their specific shards, then combine 3 shards to download and decrypt the locked vault file.
          </p>

          <div className="recovery-layout">
            {/* Step 1: Decrypt individual shard */}
            <div className="glass-panel" style={{ background: 'rgba(0,0,0,0.1)' }}>
              <h3 style={{ marginBottom: '16px' }}>step 1: decrypt your shard</h3>
              
              <div className="form-group">
                <label className="form-label">Switch Owner Email</label>
                <input
                  type="email"
                  className="form-input"
                  value={recoverOwnerEmail}
                  onChange={(e) => setRecoverOwnerEmail(e.target.value)}
                  placeholder="owner@domain.com"
                />
              </div>

              <div className="form-group">
                <label className="form-label">Heir Email</label>
                <input
                  type="email"
                  className="form-input"
                  value={recoverHeirEmail}
                  onChange={(e) => setRecoverHeirEmail(e.target.value)}
                  placeholder="your-heir@domain.com"
                />
              </div>

              <button className="btn btn-secondary" style={{ marginBottom: '20px' }} onClick={() => fetchRecoveryInfo(recoverOwnerEmail, recoverHeirEmail)}>
                Verify Switch Trigger Status & Fetch Shard
              </button>

              {recoveryHeirInfo && (
                <div style={{ padding: '16px', background: 'rgba(16, 185, 129, 0.05)', border: '1px solid var(--secure-green)', borderRadius: '8px', marginBottom: '20px' }}>
                  <p style={{ color: 'var(--secure-green)', fontSize: '0.9rem', marginBottom: '8px', fontWeight: 600 }}>
                    ✔ Switch Triggered! Shard Retrieved.
                  </p>
                  <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                    File to Decrypt: <strong>{recoveryHeirInfo.filename}</strong>
                  </p>
                </div>
              )}

              {recoveryHeirInfo && (
                <div>
                  <div className="form-group">
                    <label className="form-label">Your Decryption Password / Passphrase</label>
                    <input
                      type="password"
                      className="form-input"
                      value={recoverPassphrase}
                      onChange={(e) => setRecoverPassphrase(e.target.value)}
                      placeholder="Passphrase shared by owner"
                    />
                  </div>

                  <button className="btn btn-primary" onClick={decryptHeirShard}>
                    Decrypt Shard
                  </button>
                </div>
              )}

              {decryptedShard && (
                <div style={{ marginTop: '20px' }}>
                  <label className="form-label">Your Decrypted Shard Hex</label>
                  <textarea
                    readOnly
                    className="form-input"
                    style={{ fontFamily: 'monospace', fontSize: '0.8rem', height: '80px', resize: 'none' }}
                    value={decryptedShard}
                  />
                  <p style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginTop: '4px' }}>
                    Copy this shard and coordinate with 2 other heirs.
                  </p>
                </div>
              )}
            </div>

             {/* Step 2: Combine shards */}
            <div className="glass-panel" style={{ background: 'rgba(0,0,0,0.1)' }}>
              <h3 style={{ marginBottom: '16px', color: 'var(--accent-teal)' }}>Step 2: Combine Shards</h3>
              
              {recoveryShards.map((shard, idx) => (
                <div key={idx} className="form-group" style={{ position: 'relative' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
                    <label className="form-label" style={{ margin: 0 }}>Decrypted Shard {idx + 1}</label>
                    {recoveryShards.length > 2 && (
                      <button
                        type="button"
                        className="btn"
                        style={{ padding: '2px 8px', fontSize: '0.75rem', borderColor: 'var(--danger-crimson)', color: 'var(--danger-crimson)' }}
                        onClick={() => {
                          setRecoveryShards(prev => prev.filter((_, sIdx) => sIdx !== idx));
                        }}
                      >
                        Remove
                      </button>
                    )}
                  </div>
                  <input
                    type="text"
                    className="form-input"
                    style={{ fontFamily: 'monospace', fontSize: '0.8rem' }}
                    value={shard}
                    onChange={(e) => {
                      const val = e.target.value;
                      setRecoveryShards(prev => {
                        const copy = [...prev];
                        copy[idx] = val;
                        return copy;
                      });
                    }}
                    placeholder={`Paste decrypted shard ${idx + 1}`}
                  />
                </div>
              ))}
              
              <button
                type="button"
                className="btn btn-secondary"
                style={{ width: '100%', padding: '8px', marginBottom: '16px', fontSize: '0.85rem' }}
                onClick={() => setRecoveryShards(prev => [...prev, ''])}
              >
                + Add Shard Input
              </button>

              <button className="btn btn-primary" style={{ width: '100%', padding: '12px' }} onClick={executeRecombination}>
                Recombine Shards & Decrypt File
              </button>

              {decryptedFileUrl && (
                <div style={{ marginTop: '24px', textAlign: 'center', padding: '16px', background: 'rgba(16, 185, 129, 0.1)', border: '1px solid var(--secure-green)', borderRadius: '8px' }}>
                  <p style={{ color: 'var(--secure-green)', fontWeight: 600, marginBottom: '12px' }}>
                    🎉 Vault Decrypted Successfully!
                  </p>
                  <a
                    href={decryptedFileUrl}
                    download={decryptedFileName}
                    className="btn btn-primary"
                    style={{ textDecoration: 'none', color: '#000' }}
                  >
                    Download Decrypted: {decryptedFileName}
                  </a>
                </div>
              )}
            </div>
          </div>

          {decryptionError && (
            <div className="glass-panel" style={{ borderColor: 'var(--danger-crimson)', color: 'var(--danger-crimson)', padding: '16px' }}>
              <strong>Error:</strong> {decryptionError}
            </div>
          )}
        </main>
      )}
    </div>
  );
}

export default App;
