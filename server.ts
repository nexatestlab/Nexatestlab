import 'dotenv/config';
import { Buffer } from 'node:buffer';
import { createVerify } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express, { type Request, type Response } from 'express';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const FIREBASE_PROJECT_ID = 'nexatestlab';
const ADMIN_EMAIL = 'nexatestlabs@gmail.com';
const GOOGLE_CERTS_URL =
  'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';

interface CertCache {
  certs: Record<string, string>;
  expiresAt: number;
}

let certCache: CertCache = { certs: {}, expiresAt: 0 };

function decodeBase64UrlJson<T>(segment: string): T {
  const padded = segment.replace(/-/g, '+').replace(/_/g, '/');
  const json = Buffer.from(padded, 'base64').toString('utf8');
  return JSON.parse(json) as T;
}

async function getGooglePublicCerts(forceRefresh = false): Promise<Record<string, string>> {
  const now = Date.now();
  if (!forceRefresh && certCache.expiresAt > now && Object.keys(certCache.certs).length > 0) {
    return certCache.certs;
  }
  const resp = await fetch(GOOGLE_CERTS_URL);
  if (!resp.ok) {
    throw new Error('Unable to fetch Firebase verification certificates.');
  }
  const certs = (await resp.json()) as Record<string, string>;
  const cacheControl = resp.headers.get('cache-control') || '';
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/i);
  const maxAgeSec = maxAgeMatch ? Number(maxAgeMatch[1]) : 3600;
  certCache = {
    certs,
    expiresAt: now + Math.max(60, maxAgeSec) * 1000
  };
  return certs;
}

interface VerifiedFirebaseUser {
  uid: string;
  email: string;
  emailVerified: boolean;
}

async function verifyFirebaseAdminToken(idToken: string): Promise<VerifiedFirebaseUser> {
  const parts = idToken.split('.');
  if (parts.length !== 3) {
    throw new Error('Invalid Firebase ID token format.');
  }
  const [headerB64, payloadB64, signatureB64] = parts;
  const header = decodeBase64UrlJson<{ alg?: string; kid?: string }>(headerB64);
  const payload = decodeBase64UrlJson<{
    iss?: string;
    aud?: string;
    exp?: number;
    iat?: number;
    sub?: string;
    email?: string;
    email_verified?: boolean;
  }>(payloadB64);

  if (header.alg !== 'RS256' || !header.kid) {
    throw new Error('Unsupported token signature algorithm.');
  }

  let certs = await getGooglePublicCerts(false);
  let cert = certs[header.kid];
  if (!cert) {
    certs = await getGooglePublicCerts(true);
    cert = certs[header.kid];
  }
  if (!cert) {
    throw new Error('Token signing certificate not recognized.');
  }

  const verifier = createVerify('RSA-SHA256');
  verifier.update(`${headerB64}.${payloadB64}`);
  verifier.end();
  const signature = Buffer.from(signatureB64.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  if (!verifier.verify(cert, signature)) {
    throw new Error('Invalid Firebase ID token signature.');
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (payload.aud !== FIREBASE_PROJECT_ID) {
    throw new Error('Token audience mismatch.');
  }
  if (payload.iss !== `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`) {
    throw new Error('Token issuer mismatch.');
  }
  if (!payload.exp || payload.exp <= nowSec) {
    throw new Error('Admin session token has expired. Please sign in again.');
  }
  if (!payload.sub || typeof payload.sub !== 'string') {
    throw new Error('Token missing subject.');
  }

  const email = (payload.email || '').toLowerCase();
  const emailVerified = Boolean(payload.email_verified);
  if (email !== ADMIN_EMAIL) {
    // Also check if user has an entry in admins/{uid} via Firestore REST
    const adminDocUrl = `https://firestore.googleapis.com/v1/projects/${FIREBASE_PROJECT_ID}/databases/(default)/documents/admins/${encodeURIComponent(payload.sub)}`;
    const adminCheck = await fetch(adminDocUrl, {
      headers: { Authorization: `Bearer ${idToken}` }
    });
    if (!adminCheck.ok) {
      throw new Error('Forbidden: Admin authorization required.');
    }
  }

  return {
    uid: payload.sub,
    email,
    emailVerified
  };
}

function sanitizeDocId(raw: string): string {
  return raw.toLowerCase().replace(/[^a-z0-9_-]/g, '_').slice(0, 120);
}

async function patchFirestoreDoc(
  idToken: string,
  collectionName: string,
  docId: string,
  fields: Record<string, { stringValue?: string }>
): Promise<boolean> {
  const docName = `projects/${FIREBASE_PROJECT_ID}/databases/(default)/documents/${collectionName}/${docId}`;
  const commitUrl = `https://firestore.googleapis.com/v1/projects/${FIREBASE_PROJECT_ID}/databases/(default)/documents:commit`;
  const updateMask = [...Object.keys(fields), 'updatedAt'];
  try {
    const resp = await fetch(commitUrl, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${idToken}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        writes: [
          {
            update: {
              name: docName,
              fields
            },
            updateMask: {
              fieldPaths: updateMask
            },
            updateTransforms: [
              {
                fieldPath: 'updatedAt',
                setToServerValue: 'REQUEST_TIME'
              }
            ],
            currentDocument: {
              exists: true
            }
          }
        ]
      })
    });
    return resp.ok;
  } catch {
    return false;
  }
}

async function startServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '64kb' }));

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({ ok: true, service: 'nexatest-labs-api' });
  });

  app.post('/api/razorpay-refund', async (req: Request, res: Response) => {
    try {
      const authHeader = req.headers.authorization || '';
      const idToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
      if (!idToken) {
        res.status(401).json({ error: 'Authentication required. Please sign in as Admin.' });
        return;
      }

      const adminUser = await verifyFirebaseAdminToken(idToken);
      if (!adminUser.emailVerified) {
        res.status(403).json({
          error: 'Your Admin email must be verified in Firebase Auth before issuing refunds.'
        });
        return;
      }

      const body = (req.body || {}) as {
        ticketId?: unknown;
        paymentId?: unknown;
        amount?: unknown;
        orderId?: unknown;
      };

      const ticketId = typeof body.ticketId === 'string' ? body.ticketId.trim() : '';
      const paymentId = typeof body.paymentId === 'string' ? body.paymentId.trim() : '';
      const amount = Number(body.amount);

      if (!/^[a-zA-Z0-9_-]{1,128}$/.test(ticketId)) {
        res.status(400).json({ error: 'Invalid ticketId parameter.' });
        return;
      }
      if (!/^pay_[A-Za-z0-9]{4,80}$/.test(paymentId)) {
        res.status(400).json({
          error: 'Invalid Razorpay paymentId. Must be a valid pay_... identifier.'
        });
        return;
      }
      if (!Number.isFinite(amount) || amount < 1 || amount > 500000) {
        res.status(400).json({ error: 'Invalid refund amount.' });
        return;
      }

      const razorpayKeyId = (process.env.RAZORPAY_KEY_ID || '').trim();
      const razorpayKeySecret = (process.env.RAZORPAY_KEY_SECRET || '').trim();

      if (!razorpayKeyId || !razorpayKeySecret) {
        res.status(500).json({
          error:
            'Razorpay server credentials (RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET) are not configured in environment variables.'
        });
        return;
      }

      const authBasic = Buffer.from(`${razorpayKeyId}:${razorpayKeySecret}`).toString('base64');
      const rzpResponse = await fetch(
        `https://api.razorpay.com/v1/payments/${encodeURIComponent(paymentId)}/refund`,
        {
          method: 'POST',
          headers: {
            Authorization: `Basic ${authBasic}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            speed: 'normal'
          })
        }
      );

      const rzpData = (await rzpResponse.json().catch(() => ({}))) as {
        id?: string;
        status?: string;
        amount?: number;
        error?: { description?: string; code?: string };
      };

      if (!rzpResponse.ok || !rzpData.id || !String(rzpData.id).startsWith('rfnd_')) {
        const msg =
          rzpData?.error?.description ||
          'Razorpay Refund API declined the refund request for ' + paymentId + '.';
        res.status(rzpResponse.status >= 400 && rzpResponse.status < 500 ? rzpResponse.status : 502).json({
          error: msg,
          code: rzpData?.error?.code || 'RAZORPAY_REFUND_FAILED'
        });
        return;
      }

      const ticketDocId = sanitizeDocId(ticketId);
      const orderDocId = sanitizeDocId(paymentId);

      const [ticketSynced, orderSynced] = await Promise.all([
        patchFirestoreDoc(idToken, 'refund_tickets', ticketDocId, {
          status: { stringValue: 'refunded' },
          refundId: { stringValue: rzpData.id }
        }),
        patchFirestoreDoc(idToken, 'orders', orderDocId, {
          status: { stringValue: 'refunded' },
          refundId: { stringValue: rzpData.id }
        })
      ]);

      res.json({
        ok: true,
        refundId: rzpData.id,
        status: 'refunded',
        razorpayStatus: rzpData.status || 'processed',
        ticketId,
        paymentId,
        amount,
        firestoreSynced: ticketSynced && orderSynced
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to process Razorpay refund.';
      const statusCode =
        msg.includes('Forbidden') ? 403 : msg.includes('Token') || msg.includes('token') ? 401 : 500;
      res.status(statusCode).json({ error: msg });
    }
  });

  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa'
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found. Run npm run build first.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`NexaTest Labs server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
