import fs from 'fs';
import path from 'path';
import { S3Client, PutObjectCommand, GetObjectCommand } from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';

const UPLOADS_DIR = path.join(__dirname, '../../uploads');
const BUCKET_NAME = process.env.S3_BUCKET_NAME || 'aegis-switch-vaults';

export interface IStorage {
  saveFile(filename: string, data: Buffer): Promise<string>;
  getFile(filename: string): Promise<Buffer | null>;
  getPresignedUploadUrl(filename: string): Promise<string>;
  getPresignedDownloadUrl(filename: string): Promise<string>;
}

// AWS S3 Implementation
class S3Storage implements IStorage {
  private s3Client: S3Client;

  constructor() {
    this.s3Client = new S3Client({ region: process.env.AWS_REGION || 'us-east-1' });
  }

  public async saveFile(filename: string, data: Buffer): Promise<string> {
    const command = new PutObjectCommand({
      Bucket: BUCKET_NAME,
      Key: filename,
      Body: data,
      ContentType: 'application/octet-stream'
    });
    await this.s3Client.send(command);
    return `s3://${BUCKET_NAME}/${filename}`;
  }

  public async getFile(filename: string): Promise<Buffer | null> {
    try {
      const command = new GetObjectCommand({
        Bucket: BUCKET_NAME,
        Key: filename
      });
      const response = await this.s3Client.send(command);
      if (!response.Body) return null;
      
      const chunks = [];
      for await (const chunk of response.Body as any) {
        chunks.push(chunk);
      }
      return Buffer.concat(chunks);
    } catch (err) {
      console.error('S3 getFile error:', err);
      return null;
    }
  }

  public async getPresignedUploadUrl(filename: string): Promise<string> {
    const command = new PutObjectCommand({
      Bucket: BUCKET_NAME,
      Key: filename,
      ContentType: 'application/octet-stream'
    });
    return await getSignedUrl(this.s3Client, command, { expiresIn: 3600 });
  }

  public async getPresignedDownloadUrl(filename: string): Promise<string> {
    const command = new GetObjectCommand({
      Bucket: BUCKET_NAME,
      Key: filename
    });
    return await getSignedUrl(this.s3Client, command, { expiresIn: 3600 });
  }
}

// Local Mock Implementation
class LocalStorage implements IStorage {
  constructor() {
    if (!fs.existsSync(UPLOADS_DIR)) {
      fs.mkdirSync(UPLOADS_DIR, { recursive: true });
    }
  }

  public async saveFile(filename: string, data: Buffer): Promise<string> {
    const filePath = path.join(UPLOADS_DIR, filename);
    fs.writeFileSync(filePath, data);
    return `/api/vault/download/${filename}`;
  }

  public async getFile(filename: string): Promise<Buffer | null> {
    const filePath = path.join(UPLOADS_DIR, filename);
    if (fs.existsSync(filePath)) {
      return fs.readFileSync(filePath);
    }
    return null;
  }

  public async getPresignedUploadUrl(filename: string): Promise<string> {
    return `/api/vault/upload?email=DYNAMIC_EMAIL`;
  }

  public async getPresignedDownloadUrl(filename: string): Promise<string> {
    return `/api/vault/download/${filename}?heirEmail=DYNAMIC_HEIR`;
  }
}

export const storageService = process.env.USE_AWS === 'true' 
  ? new S3Storage() 
  : new LocalStorage();
