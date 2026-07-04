import fs from 'fs';
import path from 'path';
import { User } from '../types';
import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand, PutCommand, ScanCommand } from '@aws-sdk/lib-dynamodb';

const DB_FILE = path.join(__dirname, '../../db.json');
const TABLE_NAME = process.env.DYNAMODB_TABLE_NAME || 'AegisSwitches';

export interface IDatabase {
  getUser(email: string): Promise<User | null>;
  saveUser(user: User): Promise<void>;
  getAllUsers(): Promise<User[]>;
}

// AWS DynamoDB Implementation
class DynamoDBDatabase implements IDatabase {
  private docClient: DynamoDBDocumentClient;

  constructor() {
    const client = new DynamoDBClient({ region: process.env.AWS_REGION || 'us-east-1' });
    this.docClient = DynamoDBDocumentClient.from(client);
  }

  public async getUser(email: string): Promise<User | null> {
    try {
      const result = await this.docClient.send(new GetCommand({
        TableName: TABLE_NAME,
        Key: { email: email.toLowerCase() }
      }));
      return (result.Item as User) || null;
    } catch (err) {
      console.error('DynamoDB getUser error:', err);
      throw err;
    }
  }

  public async saveUser(user: User): Promise<void> {
    try {
      await this.docClient.send(new PutCommand({
        TableName: TABLE_NAME,
        Item: {
          ...user,
          email: user.email.toLowerCase()
        }
      }));
    } catch (err) {
      console.error('DynamoDB saveUser error:', err);
      throw err;
    }
  }

  public async getAllUsers(): Promise<User[]> {
    try {
      const result = await this.docClient.send(new ScanCommand({
        TableName: TABLE_NAME
      }));
      return (result.Items as User[]) || [];
    } catch (err) {
      console.error('DynamoDB getAllUsers error:', err);
      throw err;
    }
  }
}

// Local File-Based Implementation
class LocalDatabase implements IDatabase {
  private users: Map<string, User> = new Map();

  constructor() {
    this.load();
  }

  private load() {
    try {
      if (fs.existsSync(DB_FILE)) {
        const raw = fs.readFileSync(DB_FILE, 'utf-8');
        const data = JSON.parse(raw);
        for (const user of data) {
          this.users.set(user.email.toLowerCase(), user);
        }
      }
    } catch (err) {
      console.error('Failed to load database file:', err);
    }
  }

  private save() {
    try {
      const data = Array.from(this.users.values());
      fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2), 'utf-8');
    } catch (err) {
      console.error('Failed to save database file:', err);
    }
  }

  public async getUser(email: string): Promise<User | null> {
    this.load();
    const user = this.users.get(email.toLowerCase());
    return user || null;
  }

  public async saveUser(user: User): Promise<void> {
    this.users.set(user.email.toLowerCase(), user);
    this.save();
  }

  public async getAllUsers(): Promise<User[]> {
    this.load();
    return Array.from(this.users.values());
  }
}

export const dbService = process.env.USE_AWS === 'true' 
  ? new DynamoDBDatabase() 
  : new LocalDatabase();
export type { User };
