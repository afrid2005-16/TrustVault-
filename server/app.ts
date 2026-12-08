import type Database from 'better-sqlite3';
import cookieParser from 'cookie-parser';
import express, { type Express, type NextFunction, type Request, type Response } from 'express';
import helmet from 'helmet';
import multer from 'multer';
import { createAuditRouter } from './routes/auditRoutes.ts';
import { createAuthRouter } from './routes/authRoutes.ts';
import { createDocumentRouter } from './routes/documentRoutes.ts';
import { attachSessionMiddleware, csrfProtection } from './security/auth.ts';

export interface AppDependencies {
  db: Database.Database;
  storageDir: string;
}

export function createApp({ db, storageDir }: AppDependencies): Express {
  const app = express();

  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  app.use(
    helmet({
      // Disabled frameguard so embedded preview frames work; CSP applied directly on file routes
      frameguard: false,
      contentSecurityPolicy: false,
      crossOriginEmbedderPolicy: false,
    })
  );

  app.use(cookieParser());
  app.use(express.json({ limit: '1mb' }));
  app.use(attachSessionMiddleware(db));
  app.use('/api', csrfProtection);

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok' });
  });

  app.use('/api/auth', createAuthRouter(db));
  app.use('/api', createDocumentRouter(db, storageDir));
  app.use('/api/audit', createAuditRouter(db));

  // Any unmatched /api route returns JSON 404 instead of SPA HTML
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Centralized error handler (never leaks internal stack traces)
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof multer.MulterError) {
      if (err.code === 'LIMIT_FILE_SIZE') {
        res.status(413).json({ error: 'File exceeds the 10 MB maximum upload size.' });
        return;
      }
      res.status(400).json({ error: `Upload error: ${err.message}` });
      return;
    }

    if (err instanceof SyntaxError && 'body' in err) {
      res.status(400).json({ error: 'Malformed JSON request body.' });
      return;
    }

    res.status(500).json({ error: 'Internal server error.' });
  });

  return app;
}
