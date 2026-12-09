import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { Express, NextFunction, Request, Response } from 'express';

const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

export interface AuthenticatedInvestigator {
  investigator_id: string;
  email: string;
  display_name: string;
  role: 'lead_investigator' | 'case_investigator';
  actor_alias: string;
}

interface AuthenticatedRequest extends Request {
  investigator?: AuthenticatedInvestigator;
}

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function hashPasswordScrypt(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPasswordScrypt(password: string, stored: string): boolean {
  const [salt, hashHex] = stored.split(':');
  if (!salt || !hashHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hashHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function signSessionToken(user: AuthenticatedInvestigator): string {
  const payload = Buffer.from(
    JSON.stringify({
      ...user,
      exp: Date.now() + 1000 * 60 * 60 * 12, // 12h session
    })
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifySessionToken(token: string): AuthenticatedInvestigator | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payloadB64, sigB64] = parts;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(payloadB64).digest('base64url');
  const a = Buffer.from(sigB64);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as AuthenticatedInvestigator & {
      exp: number;
    };
    if (!parsed.exp || Date.now() > parsed.exp) return null;
    return {
      investigator_id: parsed.investigator_id,
      email: parsed.email,
      display_name: parsed.display_name,
      role: parsed.role,
      actor_alias: parsed.actor_alias,
    };
  } catch {
    return null;
  }
}

export function initFundTokenSchemaAndFixtures(db: DatabaseSync): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS investigators (
      investigator_id TEXT PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      display_name TEXT NOT NULL,
      role TEXT NOT NULL,
      actor_alias TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS recorded_transactions (
      txn_ref TEXT PRIMARY KEY,
      account_alias TEXT NOT NULL,
      amount_minor INTEGER NOT NULL,
      currency TEXT NOT NULL,
      recorded_at TEXT NOT NULL,
      verified INTEGER NOT NULL DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS complaints (
      complaint_id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      complainant_name TEXT NOT NULL,
      complainant_account_masked TEXT NOT NULL,
      raw_narrative TEXT NOT NULL,
      source_txn_ref TEXT NOT NULL,
      source_account_alias TEXT NOT NULL,
      currency TEXT NOT NULL,
      disputed_amount_minor INTEGER NOT NULL,
      assigned_investigator_id TEXT NOT NULL,
      status TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS fund_tokens (
      token_id TEXT PRIMARY KEY,
      complaint_id TEXT NOT NULL,
      source_txn_ref TEXT NOT NULL,
      source_account_alias TEXT NOT NULL,
      amount_minor INTEGER NOT NULL,
      currency TEXT NOT NULL,
      status TEXT NOT NULL,
      issued_by_alias TEXT NOT NULL,
      idempotency_key TEXT NOT NULL,
      evidence_hash TEXT NOT NULL,
      created_at TEXT NOT NULL,
      UNIQUE(complaint_id, source_txn_ref)
    );

    CREATE TABLE IF NOT EXISTS token_transactions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      token_id TEXT NOT NULL,
      txn_ref TEXT NOT NULL,
      from_alias TEXT NOT NULL,
      to_alias TEXT NOT NULL,
      amount_minor INTEGER NOT NULL,
      currency TEXT NOT NULL,
      txn_timestamp TEXT NOT NULL,
      txn_type TEXT NOT NULL,
      parent_txn_ref TEXT,
      imported_at TEXT NOT NULL,
      UNIQUE(token_id, txn_ref)
    );

    CREATE TABLE IF NOT EXISTS ledger_events (
      event_id TEXT PRIMARY KEY,
      token_id TEXT NOT NULL,
      seq_no INTEGER NOT NULL,
      event_type TEXT NOT NULL,
      timestamp TEXT NOT NULL,
      actor_alias TEXT NOT NULL,
      source_account_alias TEXT NOT NULL,
      evidence_hash TEXT NOT NULL,
      payload_json TEXT NOT NULL,
      prev_hash TEXT NOT NULL,
      event_hash TEXT NOT NULL,
      UNIQUE(token_id, seq_no)
    );
  `);

  const complaintCount = db.prepare('SELECT COUNT(*) as count FROM complaints').get() as { count: number };
  if (complaintCount.count === 0) {
    const insertTxn = db.prepare(`
      INSERT OR IGNORE INTO recorded_transactions (txn_ref, account_alias, amount_minor, currency, recorded_at, verified)
      VALUES (?, ?, ?, ?, ?, 1)
    `);
    insertTxn.run('TXN-SRC-10000', 'ACCT-VICTIM-8A2F', 1000000, 'INR', '2026-12-09T09:00:00Z');
    insertTxn.run('TXN-SRC-2000', 'ACCT-VICTIM-4B19', 200000, 'INR', '2026-12-09T08:15:00Z');
    insertTxn.run('TXN-SRC-5000', 'ACCT-RESTRICTED-9X11', 500000, 'INR', '2026-12-09T07:30:00Z');

    const insertComplaint = db.prepare(`
      INSERT OR IGNORE INTO complaints (
        complaint_id, title, category, complainant_name, complainant_account_masked,
        raw_narrative, source_txn_ref, source_account_alias, currency,
        disputed_amount_minor, assigned_investigator_id, status, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    insertComplaint.run(
      'CMP-2026-1001',
      'UPI KYC Suspension Account Takeover',
      'OTP / Banking Fraud',
      'Aarav Mehta (Restricted PII)',
      'XXXX-XXXX-4821',
      'Victim received an SMS claiming HDFC netbanking suspension and shared a 6-digit OTP on a spoofed KYC portal, resulting in an unauthorized ₹10,000 transfer.',
      'TXN-SRC-10000',
      'ACCT-VICTIM-8A2F',
      'INR',
      1000000,
      'LEAD',
      'OPEN_INVESTIGATION',
      '2026-12-09T09:02:00Z'
    );

    insertComplaint.run(
      'CMP-2026-1002',
      'Fake Remote Internship Registration Deposit',
      'Advance-Fee Job Scam',
      'Diya Nair (Restricted PII)',
      'XXXX-XXXX-1904',
      'Complainant paid a ₹2,000 refundable laptop registration deposit via UPI after receiving a spoofed remote software internship offer.',
      'TXN-SRC-2000',
      'ACCT-VICTIM-4B19',
      'INR',
      200000,
      'LEAD',
      'OPEN_INVESTIGATION',
      '2026-12-09T08:25:00Z'
    );

    insertComplaint.run(
      'CMP-2026-RESTRICTED',
      'Cross-Jurisdiction Restricted Case',
      'Unauthorized Card Cloning',
      'Restricted Complainant',
      'XXXX-XXXX-9910',
      'Assigned strictly to external investigator INV-EXT-99 to enforce case-level access control.',
      'TXN-SRC-5000',
      'ACCT-RESTRICTED-9X11',
      'INR',
      500000,
      'INV-EXT-99',
      'RESTRICTED',
      '2026-12-09T07:45:00Z'
    );
  }
}

function makeStableTokenId(complaintId: string, sourceTxnRef: string, currency: string): string {
  const digest = sha256Hex(`${complaintId}::${sourceTxnRef}::${currency}`).slice(0, 10).toUpperCase();
  return `FTK-${currency.toUpperCase()}-${digest}`;
}

function appendLedgerEvent(
  db: DatabaseSync,
  params: {
    token_id: string;
    event_type: string;
    actor_alias: string;
    source_account_alias: string;
    evidence_hash: string;
    payload: Record<string, unknown>;
  }
) {
  const lastRow = db
    .prepare('SELECT seq_no, event_hash FROM ledger_events WHERE token_id = ? ORDER BY seq_no DESC LIMIT 1')
    .get(params.token_id) as { seq_no: number; event_hash: string } | undefined;

  const seqNo = lastRow ? lastRow.seq_no + 1 : 1;
  const prevHash = lastRow ? lastRow.event_hash : 'GENESIS';
  const timestamp = new Date().toISOString();
  const eventId = `LED-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
  const payloadJson = JSON.stringify(params.payload);
  const eventHash = sha256Hex(
    `${eventId}|${params.token_id}|${params.event_type}|${payloadJson}|${prevHash}|${timestamp}`
  );

  db.prepare(`
    INSERT INTO ledger_events (
      event_id, token_id, seq_no, event_type, timestamp,
      actor_alias, source_account_alias, evidence_hash,
      payload_json, prev_hash, event_hash
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    eventId,
    params.token_id,
    seqNo,
    params.event_type,
    timestamp,
    params.actor_alias,
    params.source_account_alias,
    params.evidence_hash,
    payloadJson,
    prevHash,
    eventHash
  );

  return {
    event_id: eventId,
    token_id: params.token_id,
    seq_no: seqNo,
    event_type: params.event_type,
    timestamp,
    actor_alias: params.actor_alias,
    source_account_alias: params.source_account_alias,
    evidence_hash: params.evidence_hash,
    payload: params.payload,
    prev_hash: prevHash,
    event_hash: eventHash,
  };
}

function runPythonTraceGraph(payload: {
  token_id: string;
  source_txn_ref: string;
  source_account_alias: string;
  disputed_amount_minor: number;
  currency: string;
  transactions: Array<Record<string, unknown>>;
}): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const child = spawn('python3', ['-m', 'backend.ledger'], {
      cwd: process.cwd(),
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', (err) => reject(err));
    child.on('close', (code) => {
      if (code === 0) {
        try {
          resolve(JSON.parse(stdout) as Record<string, unknown>);
        } catch (err) {
          reject(err);
        }
      } else {
        reject(new Error(stderr || `Ledger trace exited with code ${code}`));
      }
    });
    child.stdin.write(JSON.stringify(payload));
    child.stdin.end();
  });
}

function parseCsvTransactions(csvText: string, defaultCurrency: string): Array<Record<string, unknown>> {
  const lines = csvText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length === 0) return [];

  const headerParts = lines[0].split(',').map((h) => h.trim().toLowerCase());
  const hasHeader = headerParts.includes('txn_ref') || headerParts.includes('from_alias');
  const dataLines = hasHeader ? lines.slice(1) : lines;

  const idxOf = (col: string, fallback: number) => {
    const idx = headerParts.indexOf(col);
    return idx >= 0 ? idx : fallback;
  };

  return dataLines.map((line) => {
    const cols = line.split(',').map((c) => c.trim());
    const txnRef = cols[idxOf('txn_ref', 0)] || '';
    const fromAlias = cols[idxOf('from_alias', 1)] || '';
    const toAlias = cols[idxOf('to_alias', 2)] || '';
    const rawAmount = Number(cols[idxOf('amount_minor', 3)] || '0');
    const txnTimestamp = cols[idxOf('txn_timestamp', 4)] || new Date().toISOString();
    const txnType = (cols[idxOf('txn_type', 5)] || 'TRANSFER').toUpperCase();
    const parentTxnRef = cols[idxOf('parent_txn_ref', 6)] || null;
    return {
      txn_ref: txnRef,
      from_alias: fromAlias,
      to_alias: toAlias,
      amount_minor: Number.isFinite(rawAmount) ? Math.round(rawAmount) : 0,
      currency: defaultCurrency,
      txn_timestamp: txnTimestamp,
      txn_type: txnType,
      parent_txn_ref: parentTxnRef || undefined,
    };
  });
}

function canAccessComplaint(user: AuthenticatedInvestigator, assignedInvestigatorId: string): boolean {
  if (assignedInvestigatorId === user.investigator_id) return true;
  if (assignedInvestigatorId === 'LEAD' && user.role === 'lead_investigator') return true;
  return false;
}

export function registerFundTokenRoutes(app: Express, db: DatabaseSync): void {
  const requireInvestigator = (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    if (!token) {
      res.status(401).json({ error: 'Authentication required. Sign in as an authorized investigator.' });
      return;
    }
    const verified = verifySessionToken(token);
    if (!verified) {
      res.status(401).json({ error: 'Invalid or expired investigator session token.' });
      return;
    }
    req.investigator = verified;
    next();
  };

  // Auth status (checks whether initial Lead Investigator has been claimed)
  app.get('/api/auth/status', (_req: Request, res: Response) => {
    const countRow = db.prepare('SELECT COUNT(*) as count FROM investigators').get() as { count: number };
    const envConfigured = Boolean(process.env.INVESTIGATOR_PASSCODE?.trim());
    res.json({
      claimed: countRow.count > 0,
      env_passcode_configured: envConfigured,
    });
  });

  // One-time atomic bootstrap for first-run preview workstation
  app.post('/api/auth/setup', (req: Request, res: Response) => {
    if (process.env.INVESTIGATOR_PASSCODE?.trim()) {
      res.status(409).json({ error: 'Workstation passcode is configured via environment secret; use Sign In.' });
      return;
    }
    const existing = db.prepare('SELECT COUNT(*) as count FROM investigators').get() as { count: number };
    if (existing.count > 0) {
      res.status(409).json({ error: 'Lead Investigator account has already been claimed. Please sign in.' });
      return;
    }

    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const displayName = typeof req.body?.display_name === 'string' ? req.body.display_name.trim() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!email || !email.includes('@')) {
      res.status(400).json({ error: 'Enter a valid investigator email address.' });
      return;
    }
    if (!displayName || displayName.length < 2) {
      res.status(400).json({ error: 'Display name is required.' });
      return;
    }
    if (password.length < 6) {
      res.status(400).json({ error: 'Choose a password of at least 6 characters.' });
      return;
    }

    const investigatorId = 'INV-LEAD-01';
    const actorAlias = `INV-${sha256Hex(email).slice(0, 6).toUpperCase()}`;
    const passwordHash = hashPasswordScrypt(password);
    const now = new Date().toISOString();

    db.prepare(`
      INSERT INTO investigators (investigator_id, email, display_name, role, actor_alias, password_hash, created_at)
      VALUES (?, ?, ?, 'lead_investigator', ?, ?, ?)
    `).run(investigatorId, email, displayName, actorAlias, passwordHash, now);

    const user: AuthenticatedInvestigator = {
      investigator_id: investigatorId,
      email,
      display_name: displayName,
      role: 'lead_investigator',
      actor_alias: actorAlias,
    };
    const token = signSessionToken(user);
    res.status(201).json({ token, user });
  });

  app.post('/api/auth/login', (req: Request, res: Response) => {
    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!password) {
      res.status(400).json({ error: 'Password or passcode is required.' });
      return;
    }

    const envPasscode = process.env.INVESTIGATOR_PASSCODE?.trim();
    if (envPasscode && password === envPasscode) {
      const user: AuthenticatedInvestigator = {
        investigator_id: 'INV-LEAD-01',
        email: email || 'lead@fraudshield.local',
        display_name: 'Lead Investigator',
        role: 'lead_investigator',
        actor_alias: 'INV-ENV-LEAD',
      };
      res.json({ token: signSessionToken(user), user });
      return;
    }

    if (!email) {
      res.status(400).json({ error: 'Investigator email is required.' });
      return;
    }

    const row = db
      .prepare('SELECT investigator_id, email, display_name, role, actor_alias, password_hash FROM investigators WHERE email = ?')
      .get(email) as
      | {
          investigator_id: string;
          email: string;
          display_name: string;
          role: 'lead_investigator' | 'case_investigator';
          actor_alias: string;
          password_hash: string;
        }
      | undefined;

    if (!row || !verifyPasswordScrypt(password, row.password_hash)) {
      res.status(401).json({ error: 'Invalid investigator credentials.' });
      return;
    }

    const user: AuthenticatedInvestigator = {
      investigator_id: row.investigator_id,
      email: row.email,
      display_name: row.display_name,
      role: row.role,
      actor_alias: row.actor_alias,
    };
    res.json({ token: signSessionToken(user), user });
  });

  // List complaints visible to the signed-in investigator
  app.get('/api/complaints', requireInvestigator, (req: AuthenticatedRequest, res: Response) => {
    const user = req.investigator!;
    const rows = db
      .prepare('SELECT * FROM complaints ORDER BY created_at DESC')
      .all() as Array<Record<string, unknown>>;

    const visible = rows
      .filter((row) => canAccessComplaint(user, String(row.assigned_investigator_id)))
      .map((row) => {
        const tokenRow = db
          .prepare('SELECT token_id, status, amount_minor, currency, created_at FROM fund_tokens WHERE complaint_id = ?')
          .get(String(row.complaint_id)) as Record<string, unknown> | undefined;
        return {
          ...row,
          fund_token: tokenRow || null,
        };
      });

    res.json({ items: visible });
  });

  // Get single complaint details + source transaction + fund token
  app.get('/api/complaints/:complaintId', requireInvestigator, (req: AuthenticatedRequest, res: Response) => {
    const user = req.investigator!;
    const complaintId = String(req.params.complaintId);
    const complaint = db
      .prepare('SELECT * FROM complaints WHERE complaint_id = ?')
      .get(complaintId) as Record<string, unknown> | undefined;

    if (!complaint) {
      res.status(404).json({ error: 'Complaint not found.' });
      return;
    }
    if (!canAccessComplaint(user, String(complaint.assigned_investigator_id))) {
      res.status(403).json({ error: 'Case-level authorization denied for this complaint.' });
      return;
    }

    const sourceTxn = db
      .prepare('SELECT * FROM recorded_transactions WHERE txn_ref = ?')
      .get(String(complaint.source_txn_ref)) as Record<string, unknown> | undefined;

    let fundToken = db
      .prepare('SELECT * FROM fund_tokens WHERE complaint_id = ?')
      .get(complaintId) as Record<string, unknown> | undefined;

    // Reconcile if a ledger issuance event exists without a DB projection row
    if (!fundToken) {
      const candidateTokenId = makeStableTokenId(
        complaintId,
        String(complaint.source_txn_ref),
        String(complaint.currency)
      );
      const issuedEvent = db
        .prepare("SELECT * FROM ledger_events WHERE token_id = ? AND event_type = 'TOKEN_ISSUED' LIMIT 1")
        .get(candidateTokenId) as Record<string, unknown> | undefined;
      if (issuedEvent) {
        const payload = JSON.parse(String(issuedEvent.payload_json)) as Record<string, unknown>;
        db.prepare(`
          INSERT OR IGNORE INTO fund_tokens (
            token_id, complaint_id, source_txn_ref, source_account_alias,
            amount_minor, currency, status, issued_by_alias, idempotency_key,
            evidence_hash, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, 'ISSUED', ?, ?, ?, ?)
        `).run(
          candidateTokenId,
          complaintId,
          String(complaint.source_txn_ref),
          String(issuedEvent.source_account_alias),
          Number(payload.amount_minor || complaint.disputed_amount_minor),
          String(payload.currency || complaint.currency),
          String(issuedEvent.actor_alias),
          String(payload.idempotency_key || candidateTokenId),
          String(issuedEvent.evidence_hash),
          String(issuedEvent.timestamp)
        );
        fundToken = db
          .prepare('SELECT * FROM fund_tokens WHERE token_id = ?')
          .get(candidateTokenId) as Record<string, unknown> | undefined;
      }
    }

    res.json({
      complaint,
      source_transaction: sourceTxn || null,
      fund_token: fundToken || null,
    });
  });

  // Idempotent Permanent Fund Token Issuance
  app.post('/api/complaints/:complaintId/fund-token', requireInvestigator, (req: AuthenticatedRequest, res: Response) => {
    const user = req.investigator!;
    const complaintId = String(req.params.complaintId);
    const complaint = db
      .prepare('SELECT * FROM complaints WHERE complaint_id = ?')
      .get(complaintId) as Record<string, unknown> | undefined;

    if (!complaint) {
      res.status(404).json({ error: 'Complaint not found.' });
      return;
    }
    if (!canAccessComplaint(user, String(complaint.assigned_investigator_id))) {
      res.status(403).json({ error: 'Case-level authorization denied for this complaint.' });
      return;
    }

    const sourceTxnRef = String(complaint.source_txn_ref);
    const sourceTxn = db
      .prepare('SELECT * FROM recorded_transactions WHERE txn_ref = ? AND verified = 1')
      .get(sourceTxnRef) as Record<string, unknown> | undefined;
    if (!sourceTxn) {
      res.status(400).json({ error: 'Complaint must be linked to a verified recorded transaction.' });
      return;
    }

    const requestedMinor =
      req.body?.disputed_amount_minor !== undefined
        ? Number(req.body.disputed_amount_minor)
        : Number(complaint.disputed_amount_minor);

    if (!Number.isInteger(requestedMinor) || requestedMinor <= 0) {
      res.status(400).json({ error: 'Disputed amount must be a positive integer in minor units (e.g. paise).' });
      return;
    }

    const currency = String(complaint.currency || sourceTxn.currency || 'INR').toUpperCase();
    const tokenId = makeStableTokenId(complaintId, sourceTxnRef, currency);
    const idempotencyKey =
      typeof req.body?.idempotency_key === 'string' && req.body.idempotency_key.trim()
        ? req.body.idempotency_key.trim().slice(0, 80)
        : `${complaintId}:${sourceTxnRef}`;

    // 1. Reconcile against committed ledger events BEFORE creating a new issuance
    const existingLedgerEvent = db
      .prepare("SELECT * FROM ledger_events WHERE token_id = ? AND event_type = 'TOKEN_ISSUED' LIMIT 1")
      .get(tokenId) as Record<string, unknown> | undefined;

    if (existingLedgerEvent) {
      const payload = JSON.parse(String(existingLedgerEvent.payload_json)) as Record<string, unknown>;
      const existingTokenRow = db
        .prepare('SELECT * FROM fund_tokens WHERE token_id = ?')
        .get(tokenId) as Record<string, unknown> | undefined;

      const recovered = !existingTokenRow;
      if (recovered) {
        db.prepare(`
          INSERT OR IGNORE INTO fund_tokens (
            token_id, complaint_id, source_txn_ref, source_account_alias,
            amount_minor, currency, status, issued_by_alias, idempotency_key,
            evidence_hash, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, 'ISSUED', ?, ?, ?, ?)
        `).run(
          tokenId,
          complaintId,
          sourceTxnRef,
          String(existingLedgerEvent.source_account_alias),
          Number(payload.amount_minor || requestedMinor),
          currency,
          String(existingLedgerEvent.actor_alias),
          idempotencyKey,
          String(existingLedgerEvent.evidence_hash),
          String(existingLedgerEvent.timestamp)
        );
      }

      const tokenRow = db.prepare('SELECT * FROM fund_tokens WHERE token_id = ?').get(tokenId);
      res.json({
        fund_token: tokenRow,
        idempotent_replay: true,
        recovered_from_ledger: recovered,
      });
      return;
    }

    // 2. Validate total allocations against source transaction amount stay within bounds
    const allocSumRow = db
      .prepare('SELECT COALESCE(SUM(amount_minor), 0) as allocated FROM fund_tokens WHERE source_txn_ref = ?')
      .get(sourceTxnRef) as { allocated: number };
    const sourceAmountMinor = Number(sourceTxn.amount_minor);
    if (allocSumRow.allocated + requestedMinor > sourceAmountMinor) {
      res.status(400).json({
        error: `Requested allocation (${requestedMinor}) exceeds available source transaction amount (${sourceAmountMinor - allocSumRow.allocated}).`,
      });
      return;
    }

    // 3. Pseudonymous evidence hash (zero PII stored on ledger)
    const evidenceHash = sha256Hex(
      `${complaintId}|${sourceTxnRef}|${requestedMinor}|${currency}|${String(complaint.raw_narrative)}`
    );
    const sourceAccountAlias = String(complaint.source_account_alias);

    const ledgerEvent = appendLedgerEvent(db, {
      token_id: tokenId,
      event_type: 'TOKEN_ISSUED',
      actor_alias: user.actor_alias,
      source_account_alias: sourceAccountAlias,
      evidence_hash: evidenceHash,
      payload: {
        complaint_ref: complaintId,
        source_txn_ref: sourceTxnRef,
        amount_minor: requestedMinor,
        currency,
        idempotency_key: idempotencyKey,
        note: 'Evidentiary attribution token issued; does not move funds or freeze accounts.',
      },
    });

    if (req.body?.simulate_db_fail_after_ledger === true) {
      res.status(500).json({
        error: 'Simulated database projection failure after ledger commit. Retry issuance to reconcile.',
        ledger_event_id: ledgerEvent.event_id,
      });
      return;
    }

    db.prepare(`
      INSERT INTO fund_tokens (
        token_id, complaint_id, source_txn_ref, source_account_alias,
        amount_minor, currency, status, issued_by_alias, idempotency_key,
        evidence_hash, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'ISSUED', ?, ?, ?, ?)
    `).run(
      tokenId,
      complaintId,
      sourceTxnRef,
      sourceAccountAlias,
      requestedMinor,
      currency,
      user.actor_alias,
      idempotencyKey,
      evidenceHash,
      ledgerEvent.timestamp
    );

    const created = db.prepare('SELECT * FROM fund_tokens WHERE token_id = ?').get(tokenId);
    res.status(201).json({
      fund_token: created,
      ledger_event: ledgerEvent,
      idempotent_replay: false,
      recovered_from_ledger: false,
    });
  });

  // Helper to authorize token access via its linked complaint
  function loadAuthorizedToken(tokenId: string, user: AuthenticatedInvestigator, res: Response) {
    const token = db
      .prepare('SELECT * FROM fund_tokens WHERE token_id = ?')
      .get(tokenId) as Record<string, unknown> | undefined;
    if (!token) {
      res.status(404).json({ error: 'Fund Token not found.' });
      return null;
    }
    const complaint = db
      .prepare('SELECT * FROM complaints WHERE complaint_id = ?')
      .get(String(token.complaint_id)) as Record<string, unknown> | undefined;
    if (!complaint || !canAccessComplaint(user, String(complaint.assigned_investigator_id))) {
      res.status(403).json({ error: 'Case-level authorization denied for this Fund Token.' });
      return null;
    }
    return { token, complaint };
  }

  app.get('/api/fund-tokens/:tokenId', requireInvestigator, async (req: AuthenticatedRequest, res: Response) => {
    const ctx = loadAuthorizedToken(String(req.params.tokenId), req.investigator!, res);
    if (!ctx) return;

    const txns = db
      .prepare('SELECT * FROM token_transactions WHERE token_id = ? ORDER BY txn_timestamp ASC, txn_ref ASC')
      .all(String(ctx.token.token_id)) as Array<Record<string, unknown>>;

    try {
      const graph = await runPythonTraceGraph({
        token_id: String(ctx.token.token_id),
        source_txn_ref: String(ctx.token.source_txn_ref),
        source_account_alias: String(ctx.token.source_account_alias),
        disputed_amount_minor: Number(ctx.token.amount_minor),
        currency: String(ctx.token.currency),
        transactions: txns,
      });
      res.json({ fund_token: ctx.token, trace: graph });
    } catch (err) {
      res.status(500).json({ error: (err as Error).message });
    }
  });

  app.get('/api/fund-tokens/:tokenId/events', requireInvestigator, (req: AuthenticatedRequest, res: Response) => {
    const ctx = loadAuthorizedToken(String(req.params.tokenId), req.investigator!, res);
    if (!ctx) return;

    const rows = db
      .prepare('SELECT * FROM ledger_events WHERE token_id = ? ORDER BY seq_no ASC')
      .all(String(ctx.token.token_id)) as Array<Record<string, unknown>>;

    let prev = 'GENESIS';
    let chainValid = true;
    const events = rows.map((row) => {
      const expected = sha256Hex(
        `${row.event_id}|${row.token_id}|${row.event_type}|${row.payload_json}|${prev}|${row.timestamp}`
      );
      if (row.prev_hash !== prev || row.event_hash !== expected) {
        chainValid = false;
      }
      prev = String(row.event_hash);
      return {
        event_id: row.event_id,
        token_id: row.token_id,
        seq_no: row.seq_no,
        event_type: row.event_type,
        timestamp: row.timestamp,
        actor_alias: row.actor_alias,
        source_account_alias: row.source_account_alias,
        evidence_hash: row.evidence_hash,
        payload: JSON.parse(String(row.payload_json)),
        prev_hash: row.prev_hash,
        event_hash: row.event_hash,
      };
    });

    res.json({
      token_id: ctx.token.token_id,
      chain_verified: chainValid,
      events,
    });
  });

  app.get('/api/fund-tokens/:tokenId/graph', requireInvestigator, async (req: AuthenticatedRequest, res: Response) => {
    const ctx = loadAuthorizedToken(String(req.params.tokenId), req.investigator!, res);
    if (!ctx) return;

    const txns = db
      .prepare('SELECT * FROM token_transactions WHERE token_id = ? ORDER BY txn_timestamp ASC, txn_ref ASC')
      .all(String(ctx.token.token_id)) as Array<Record<string, unknown>>;

    try {
      const graph = await runPythonTraceGraph({
        token_id: String(ctx.token.token_id),
        source_txn_ref: String(ctx.token.source_txn_ref),
        source_account_alias: String(ctx.token.source_account_alias),
        disputed_amount_minor: Number(ctx.token.amount_minor),
        currency: String(ctx.token.currency),
        transactions: txns,
      });
      res.json(graph);
    } catch (err) {
      res.status(500).json({ error: (err as Error).message });
    }
  });

  app.post(
    '/api/fund-tokens/:tokenId/transactions/import',
    requireInvestigator,
    async (req: AuthenticatedRequest, res: Response) => {
      const ctx = loadAuthorizedToken(String(req.params.tokenId), req.investigator!, res);
      if (!ctx) return;

      const tokenId = String(ctx.token.token_id);
      const currency = String(ctx.token.currency);
      const format = req.body?.format === 'csv' ? 'csv' : 'json';

      let incoming: Array<Record<string, unknown>> = [];
      if (format === 'csv' && typeof req.body?.csv_text === 'string') {
        incoming = parseCsvTransactions(req.body.csv_text, currency);
      } else if (Array.isArray(req.body?.transactions)) {
        incoming = req.body.transactions as Array<Record<string, unknown>>;
      } else {
        res.status(400).json({ error: 'Provide transactions array (JSON) or csv_text (CSV).' });
        return;
      }

      if (incoming.length === 0) {
        res.status(400).json({ error: 'No valid transaction rows found in import payload.' });
        return;
      }

      const now = new Date().toISOString();
      const insertStmt = db.prepare(`
        INSERT OR IGNORE INTO token_transactions (
          token_id, txn_ref, from_alias, to_alias, amount_minor,
          currency, txn_timestamp, txn_type, parent_txn_ref, imported_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);

      let insertedCount = 0;
      let duplicatesSkipped = 0;

      for (const row of incoming) {
        const txnRef = typeof row.txn_ref === 'string' ? row.txn_ref.trim() : '';
        const fromAlias = typeof row.from_alias === 'string' ? row.from_alias.trim() : '';
        const toAlias = typeof row.to_alias === 'string' ? row.to_alias.trim() : '';
        const amountMinor = Number(row.amount_minor);
        const txnType = typeof row.txn_type === 'string' ? row.txn_type.toUpperCase() : 'TRANSFER';
        const txnTimestamp = typeof row.txn_timestamp === 'string' && row.txn_timestamp.trim() ? row.txn_timestamp.trim() : now;
        const parentRef = typeof row.parent_txn_ref === 'string' ? row.parent_txn_ref.trim() : null;

        if (!txnRef || !fromAlias || !toAlias || !Number.isInteger(amountMinor) || amountMinor <= 0) {
          continue;
        }

        const result = insertStmt.run(
          tokenId,
          txnRef,
          fromAlias,
          toAlias,
          amountMinor,
          String(row.currency || currency).toUpperCase(),
          txnTimestamp,
          ['TRANSFER', 'CASH_OUT', 'REVERSAL'].includes(txnType) ? txnType : 'TRANSFER',
          parentRef,
          now
        );
        if (result.changes > 0) {
          insertedCount += 1;
        } else {
          duplicatesSkipped += 1;
        }
      }

      const allTxns = db
        .prepare('SELECT * FROM token_transactions WHERE token_id = ? ORDER BY txn_timestamp ASC, txn_ref ASC')
        .all(tokenId) as Array<Record<string, unknown>>;

      try {
        const graph = await runPythonTraceGraph({
          token_id: tokenId,
          source_txn_ref: String(ctx.token.source_txn_ref),
          source_account_alias: String(ctx.token.source_account_alias),
          disputed_amount_minor: Number(ctx.token.amount_minor),
          currency,
          transactions: allTxns,
        });

        let ledgerEvent = null;
        if (insertedCount > 0) {
          const batchHash = sha256Hex(
            JSON.stringify(allTxns.map((t) => `${t.txn_ref}:${t.from_alias}->${t.to_alias}:${t.amount_minor}`))
          );
          ledgerEvent = appendLedgerEvent(db, {
            token_id: tokenId,
            event_type: 'TRACE_UPDATED',
            actor_alias: req.investigator!.actor_alias,
            source_account_alias: String(ctx.token.source_account_alias),
            evidence_hash: batchHash,
            payload: {
              inserted_count: insertedCount,
              duplicates_skipped: duplicatesSkipped,
              traced_amount_minor: graph.traced_amount_minor,
              untraced_amount_minor: graph.untraced_amount_minor,
              recorded_cash_out_minor: graph.recorded_cash_out_minor,
              allocation_rule: graph.allocation_rule,
            },
          });
        }

        res.json({
          inserted_count: insertedCount,
          duplicates_skipped: duplicatesSkipped,
          ledger_event: ledgerEvent,
          graph,
        });
      } catch (err) {
        res.status(500).json({ error: (err as Error).message });
      }
    }
  );

  // Rebuild projection view from committed ledger events + transaction log
  app.post('/api/fund-tokens/:tokenId/rebuild', requireInvestigator, async (req: AuthenticatedRequest, res: Response) => {
    const ctx = loadAuthorizedToken(String(req.params.tokenId), req.investigator!, res);
    if (!ctx) return;

    const tokenId = String(ctx.token.token_id);
    const txns = db
      .prepare('SELECT * FROM token_transactions WHERE token_id = ? ORDER BY txn_timestamp ASC, txn_ref ASC')
      .all(tokenId) as Array<Record<string, unknown>>;

    try {
      const graph = await runPythonTraceGraph({
        token_id: tokenId,
        source_txn_ref: String(ctx.token.source_txn_ref),
        source_account_alias: String(ctx.token.source_account_alias),
        disputed_amount_minor: Number(ctx.token.amount_minor),
        currency: String(ctx.token.currency),
        transactions: txns,
      });
      res.json({ rebuilt_from_ledger: true, graph });
    } catch (err) {
      res.status(500).json({ error: (err as Error).message });
    }
  });
}
