import fs from 'fs';
import path from 'path';
import { SESClient, SendEmailCommand } from '@aws-sdk/client-ses';

const LOG_FILE = path.join(__dirname, '../../emails.log');
const SENDER_EMAIL = process.env.SES_SENDER_EMAIL || 'no-reply@aegisswitch.com';

export interface IEmail {
  sendEmail(to: string, subject: string, body: string): Promise<void>;
}

// AWS SES Implementation
class SESEmail implements IEmail {
  private sesClient: SESClient;

  constructor() {
    this.sesClient = new SESClient({ region: process.env.AWS_REGION || 'us-east-1' });
  }

  public async sendEmail(to: string, subject: string, body: string): Promise<void> {
    try {
      const command = new SendEmailCommand({
        Source: SENDER_EMAIL,
        Destination: {
          ToAddresses: [to]
        },
        Message: {
          Subject: {
            Data: subject
          },
          Body: {
            Text: {
              Data: body
            }
          }
        }
      });
      await this.sesClient.send(command);
      console.log(`[AWS SES SENT] To: ${to} | Subject: ${subject}`);
    } catch (err) {
      console.error('AWS SES sendEmail error:', err);
      // Fallback to file logging if SES client fails during deployment validation
      await this.logToFile(to, subject, body);
    }
  }

  private async logToFile(to: string, subject: string, body: string) {
    const entry = `\n[AWS SES FAILED - LOG FALLBACK]\nTo: ${to}\nSubject: ${subject}\nBody: ${body}\n`;
    fs.appendFileSync(LOG_FILE, entry, 'utf-8');
  }
}

// Local Logger Implementation
class LocalEmail implements IEmail {
  public async sendEmail(to: string, subject: string, body: string): Promise<void> {
    const logEntry = `
========================================
[EMAIL SENT]
Timestamp: ${new Date().toISOString()}
To: ${to}
Subject: ${subject}
----------------------------------------
${body}
========================================
\n`;
    
    console.log(`[EMAIL DISPATCHED] To: ${to} | Subject: ${subject}`);
    fs.appendFileSync(LOG_FILE, logEntry, 'utf-8');
  }
}

export const emailService = process.env.USE_AWS === 'true' 
  ? new SESEmail() 
  : new LocalEmail();
