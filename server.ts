import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express, { type NextFunction, type Request, type Response } from 'express';
import {
  detectImageFormat,
  GalleryRepository,
  MAX_IMAGE_BYTES,
  validateGalleryInput,
} from './src/server/galleryStore.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';
const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours

const repo = new GalleryRepository(path.resolve(__dirname, 'data'));

// In-memory owner session tokens (Bearer token auth; never persisted to client localStorage)
const activeSessions = new Map<string, number>();

// Lightweight brute-force protection for owner login attempts
const loginFailures = new Map<string, { count: number; resetAt: number }>();
const MAX_LOGIN_ATTEMPTS = 10;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;

function issueSessionToken(): string {
  const token = crypto.randomBytes(32).toString('hex');
  activeSessions.set(token, Date.now() + SESSION_TTL_MS);
  return token;
}

function extractBearerToken(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return null;
  }
  const token = authHeader.slice('Bearer '.length).trim();
  return token.length > 0 ? token : null;
}

function requireOwnerAuth(req: Request, res: Response, next: NextFunction): void {
  const token = extractBearerToken(req);
  if (!token) {
    res.status(401).json({ error: 'Owner sign-in is required for this action.' });
    return;
  }
  const expiresAt = activeSessions.get(token);
  if (!expiresAt || Date.now() > expiresAt) {
    if (expiresAt) {
      activeSessions.delete(token);
    }
    res.status(401).json({ error: 'Owner session expired. Please sign in again.' });
    return;
  }
  next();
}

function getClientKey(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim().length > 0) {
    return forwarded.split(',')[0].trim();
  }
  return req.ip || 'local';
}

function isRateLimited(clientKey: string): boolean {
  const entry = loginFailures.get(clientKey);
  if (!entry) return false;
  if (Date.now() > entry.resetAt) {
    loginFailures.delete(clientKey);
    return false;
  }
  return entry.count >= MAX_LOGIN_ATTEMPTS;
}

function recordLoginFailure(clientKey: string): void {
  const now = Date.now();
  const entry = loginFailures.get(clientKey);
  if (!entry || now > entry.resetAt) {
    loginFailures.set(clientKey, { count: 1, resetAt: now + LOGIN_WINDOW_MS });
  } else {
    entry.count += 1;
  }
}

async function startServer(): Promise<void> {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '8mb' }));

  // Public: list Project Gallery photos & prices (never includes locations)
  app.get('/api/gallery', (_req: Request, res: Response) => {
    res.json({ items: repo.listItems() });
  });

  // Public: serve owner-uploaded gallery photos safely with strict path confinement
  app.get('/api/gallery/uploads/:filename', (req: Request, res: Response) => {
    const filename = String(req.params.filename || '');
    const resolved = repo.getUploadPath(filename);
    if (!resolved || !fs.existsSync(resolved)) {
      res.status(404).json({ error: 'Image not found.' });
      return;
    }

    const ext = path.extname(resolved).toLowerCase();
    const contentType =
      ext === '.png' ? 'image/png' : ext === '.webp' ? 'image/webp' : 'image/jpeg';

    res.setHeader('Content-Type', contentType);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'public, max-age=86400');
    res.sendFile(resolved);
  });

  // Public: check whether Owner Passcode is already configured
  app.get('/api/owner/status', (_req: Request, res: Response) => {
    res.json(repo.getOwnerAuthStatus(process.env.OWNER_PASSCODE));
  });

  // First-run one-time Owner Passcode setup (disabled once claimed or if OWNER_PASSCODE env var is set)
  app.post('/api/owner/setup', (req: Request, res: Response) => {
    const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode : '';
    const result = repo.claimInitialPasscode(passcode, process.env.OWNER_PASSCODE);
    if (!result.ok) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    const token = issueSessionToken();
    res.status(201).json({ token });
  });

  // Owner sign-in
  app.post('/api/owner/login', (req: Request, res: Response) => {
    const clientKey = getClientKey(req);
    if (isRateLimited(clientKey)) {
      res.status(429).json({ error: 'Too many failed attempts. Please wait a few minutes.' });
      return;
    }

    const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode : '';
    const ok = repo.verifyOwnerPasscode(passcode, process.env.OWNER_PASSCODE);
    if (!ok) {
      recordLoginFailure(clientKey);
      res.status(401).json({ error: 'Incorrect owner passcode.' });
      return;
    }

    loginFailures.delete(clientKey);
    const token = issueSessionToken();
    res.json({ token });
  });

  // Owner sign-out
  app.post('/api/owner/logout', (req: Request, res: Response) => {
    const token = extractBearerToken(req);
    if (token) {
      activeSessions.delete(token);
    }
    res.json({ ok: true });
  });

  // Owner-only: upload a new photo + price to Project Gallery
  app.post('/api/gallery', requireOwnerAuth, (req: Request, res: Response) => {
    const validated = validateGalleryInput({
      title: req.body?.title,
      paverStyle: req.body?.paverStyle,
      category: req.body?.category,
      pricePerSqFt: req.body?.pricePerSqFt,
      areaSqFt: req.body?.areaSqFt,
      year: req.body?.year,
    });

    if (!validated.ok) {
      res.status(400).json({ error: validated.error });
      return;
    }

    const rawBase64 = typeof req.body?.imageBase64 === 'string' ? req.body.imageBase64.trim() : '';
    if (!rawBase64) {
      res.status(400).json({ error: 'Please select a photo to upload.' });
      return;
    }

    // Strip optional data URL prefix safely before decoding binary bytes
    const strippedBase64 = rawBase64.includes(',') ? rawBase64.split(',').pop() || '' : rawBase64;
    if (!/^[A-Za-z0-9+/=\s]+$/.test(strippedBase64)) {
      res.status(400).json({ error: 'Invalid image encoding.' });
      return;
    }

    const imageBuffer = Buffer.from(strippedBase64, 'base64');
    if (imageBuffer.length === 0 || imageBuffer.length > MAX_IMAGE_BYTES) {
      res.status(400).json({ error: 'Photo must be a valid image under 5 MB.' });
      return;
    }

    const format = detectImageFormat(imageBuffer);
    if (!format) {
      res.status(400).json({ error: 'Only JPG, PNG, and WebP photos are supported.' });
      return;
    }

    const item = repo.addItem(validated.value, imageBuffer, format.ext);
    res.status(201).json({ item });
  });

  // Owner-only: update price or details of a Project Gallery item
  app.patch('/api/gallery/:id', requireOwnerAuth, (req: Request, res: Response) => {
    const id = String(req.params.id || '');
    const result = repo.updateItem(id, {
      title: req.body?.title,
      paverStyle: req.body?.paverStyle,
      category: req.body?.category,
      pricePerSqFt: req.body?.pricePerSqFt,
      areaSqFt: req.body?.areaSqFt,
    });

    if (!result.ok) {
      res.status(result.status).json({ error: result.error });
      return;
    }

    res.json({ item: result.item });
  });

  // Owner-only: delete a Project Gallery photo
  app.delete('/api/gallery/:id', requireOwnerAuth, (req: Request, res: Response) => {
    const id = String(req.params.id || '');
    const deleted = repo.deleteItem(id);
    if (!deleted) {
      res.status(404).json({ error: 'Project photo not found.' });
      return;
    }
    res.json({ ok: true });
  });

  // Reject unknown API routes cleanly as JSON
  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'API route not found.' });
  });

  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`B C R Paver Block server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
