import nodemailer, { type Transporter } from 'nodemailer';
import type { AppConfig } from '../config/env.js';
import { generateUuid } from '../crypto/encryption.js';
import type { DbAdapter } from '../db/types.js';

export interface OutboxEmailRecord {
  id: string;
  to_email: string;
  subject: string;
  body_text: string;
  body_html: string;
  status: 'stored' | 'sent' | 'failed';
  error_message: string | null;
  created_at: number;
}

export class MailerService {
  private readonly transporter: Transporter | null;

  constructor(
    private readonly db: DbAdapter,
    private readonly config: AppConfig
  ) {
    if (config.smtp) {
      this.transporter = nodemailer.createTransport({
        host: config.smtp.host,
        port: config.smtp.port,
        secure: config.smtp.secure,
        auth:
          config.smtp.user && config.smtp.pass
            ? { user: config.smtp.user, pass: config.smtp.pass }
            : undefined,
      });
    } else {
      this.transporter = null;
    }
  }

  async sendEmail(input: {
    to: string;
    subject: string;
    text: string;
    html: string;
  }): Promise<string> {
    const id = generateUuid();
    const now = Date.now();
    let status: 'stored' | 'sent' | 'failed' = 'stored';
    let errorMessage: string | null = null;

    if (this.transporter && this.config.smtp) {
      try {
        await this.transporter.sendMail({
          from: this.config.smtp.from,
          to: input.to,
          subject: input.subject,
          text: input.text,
          html: input.html,
        });
        status = 'sent';
      } catch (err) {
        status = 'failed';
        errorMessage = err instanceof Error ? err.message : 'SMTP delivery failed';
      }
    }

    await this.db.execute(
      `INSERT INTO email_outbox (id, to_email, subject, body_text, body_html, status, error_message, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [id, input.to, input.subject, input.text, input.html, status, errorMessage, now]
    );

    return id;
  }

  async sendVerificationEmail(email: string, name: string, token: string): Promise<void> {
    const url = `${this.config.issuerUrl}/verify-email?token=${encodeURIComponent(token)}`;
    const brand = this.config.providerName;
    await this.sendEmail({
      to: email,
      subject: `Verify your ${brand} email address`,
      text: `Hello ${name},\n\nPlease verify your ${brand} email address by visiting:\n${url}\n\nThis link expires in 24 hours.`,
      html: `<div style="font-family:system-ui,sans-serif;max-width:520px;margin:auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px;">
        <h2 style="margin:0 0 12px;color:#0f172a;">Verify your ${brand} account</h2>
        <p style="color:#475569;">Hello ${name}, click the button below to verify your email address.</p>
        <p style="margin:24px 0;"><a href="${url}" style="background:#2563eb;color:#fff;padding:12px 20px;border-radius:8px;text-decoration:none;font-weight:600;">Verify Email</a></p>
        <p style="font-size:12px;color:#64748b;">Link expires in 24 hours. Direct URL: ${url}</p>
      </div>`,
    });
  }

  async sendPasswordResetEmail(email: string, name: string, token: string): Promise<void> {
    const url = `${this.config.issuerUrl}/reset-password?token=${encodeURIComponent(token)}`;
    const brand = this.config.providerName;
    await this.sendEmail({
      to: email,
      subject: `Reset your ${brand} password`,
      text: `Hello ${name},\n\nReset your ${brand} password using this link:\n${url}\n\nThis link expires in 15 minutes. If you did not request this, you can safely ignore it.`,
      html: `<div style="font-family:system-ui,sans-serif;max-width:520px;margin:auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px;">
        <h2 style="margin:0 0 12px;color:#0f172a;">Reset your ${brand} password</h2>
        <p style="color:#475569;">Hello ${name}, we received a request to reset your password.</p>
        <p style="margin:24px 0;"><a href="${url}" style="background:#2563eb;color:#fff;padding:12px 20px;border-radius:8px;text-decoration:none;font-weight:600;">Reset Password</a></p>
        <p style="font-size:12px;color:#64748b;">Link expires in 15 minutes. Direct URL: ${url}</p>
      </div>`,
    });
  }

  async listOutbox(limit = 50): Promise<OutboxEmailRecord[]> {
    return this.db.query<OutboxEmailRecord>(
      `SELECT * FROM email_outbox ORDER BY created_at DESC LIMIT $1`,
      [Math.min(limit, 200)]
    );
  }
}
