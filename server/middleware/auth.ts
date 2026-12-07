import type { Request, Response, NextFunction } from 'express';
import { AuthService } from '../services/authService.js';
import type { UserRole } from '../types/phishpilot.js';

/** Session id from the `Authorization: Bearer` header or the `msec_session` cookie. */
export function getSessionId(req: Request): string | undefined {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) return authHeader.slice(7);
  const match = req.headers.cookie?.match(/msec_session=([a-zA-Z0-9_-]+)/);
  return match ? match[1] : undefined;
}

const RANK: Record<UserRole, number> = { READONLY: 0, ANALYST: 1, ADMIN: 2 };

/**
 * Routes under /api that work without a login. Paths are relative to /api.
 * - /auth/* is login, Microsoft sign-in, /me and logout; /auth/users is user management and is NOT public.
 * - POST /phishpilot/analyze is called by the Outlook add-in, which runs inside Outlook and has no mSec session.
 *   It only analyses the mail it is given and returns the result.
 */
function isPublic(req: Request): boolean {
  const p = req.path;
  if (p.startsWith('/auth/') && !p.startsWith('/auth/users')) return true;
  if (req.method === 'GET' && (p === '/health' || p === '/config' || p === '/phishpilot/manifest.xml')) return true;
  if (req.method === 'POST' && p === '/phishpilot/analyze') return true;
  return false;
}

/**
 * Routes that need the ADMIN role, whatever the method: they hold secrets, manage users, change system
 * configuration, delete everything at once, or act on the whole Microsoft 365 tenant.
 */
function needsAdmin(req: Request): boolean {
  const p = req.path;
  const m = req.method;
  if (/^\/(users|connectors|webhooks|demo)(\/|$)/.test(p)) return true;
  if (p.startsWith('/auth/users')) return true;
  if (p === '/scheduler/config' && m !== 'GET') return true;
  if (p === '/phishpilot/mailbox/config') return true;
  if (m === 'DELETE' && (p === '/incidents' || p === '/phishpilot/reports' || p === '/sync/logs')) return true;
  if (m === 'POST' && p === '/sync/clear') return true;
  if (m === 'POST' && /^\/phishpilot\/reports\/[^/]+\/(purge|block-sender|revoke-sessions)$/.test(p)) return true;
  return false;
}

/**
 * Mounted on /api. Everything needs a login except the routes in isPublic(). READONLY users can only read;
 * changes need ANALYST, and the routes in needsAdmin() need ADMIN. The signed-in user is put in res.locals.user.
 */
export function apiAuth(req: Request, res: Response, next: NextFunction): void {
  if (isPublic(req)) return next();

  const user = AuthService.getSession(getSessionId(req));
  if (!user.isAuthenticated) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  res.locals.user = user;

  const required: UserRole = needsAdmin(req)
    ? 'ADMIN'
    : req.method === 'GET' || req.method === 'HEAD'
      ? 'READONLY'
      : 'ANALYST';
  if (RANK[user.role as UserRole] < RANK[required]) {
    res.status(403).json({ error: `Access denied: ${required} role required.` });
    return;
  }
  next();
}
