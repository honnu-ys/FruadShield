import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';
import { initFundTokenSchemaAndFixtures, registerFundTokenRoutes } from './server_fund_token.ts';

dotenv.config();

const PORT = 3000;
const SQLITE_DB_PATH = process.env.SQLITE_DB_PATH || path.resolve(process.cwd(), 'fraudshield_local.db');
const STORAGE_BACKEND = process.env.DYNAMODB_TABLE ? 'aws_dynamodb' : 'local_sqlite';

const db = new DatabaseSync(SQLITE_DB_PATH);
db.exec('PRAGMA journal_mode = WAL;');
db.exec(`
  CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    content_type TEXT NOT NULL,
    input_preview TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    risk_level TEXT NOT NULL,
    summary TEXT NOT NULL,
    indicators_json TEXT NOT NULL,
    recommendations_json TEXT NOT NULL,
    analysis_mode TEXT NOT NULL,
    storage_backend TEXT NOT NULL,
    is_demo INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS community_reports (
    report_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    category TEXT NOT NULL,
    content_type TEXT NOT NULL,
    target_preview TEXT NOT NULL,
    description TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    reporter_region TEXT NOT NULL,
    storage_backend TEXT NOT NULL,
    is_demo INTEGER NOT NULL DEFAULT 0
  );
`);

function seedDemonstrationBaseline(): void {
  const scanCountRow = db.prepare('SELECT COUNT(*) as count FROM scans').get() as { count: number };
  if (scanCountRow.count === 0) {
    const insertScan = db.prepare(`
      INSERT OR IGNORE INTO scans (
        scan_id, timestamp, content_type, input_preview,
        risk_score, risk_level, summary, indicators_json,
        recommendations_json, analysis_mode, storage_backend, is_demo
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const demoScans = [
      {
        scan_id: 'FS-DEMO-1041',
        timestamp: new Date(Date.now() - 1000 * 60 * 140).toISOString(),
        content_type: 'message',
        input_preview: 'Dear Customer, your HDFC Bank netbanking has been suspended due to incomplete KYC. Update PAN at http://hdfc-kyc-update.top/login',
        risk_score: 94,
        risk_level: 'HIGH',
        summary: 'High deception risk detected (94/100) across 4 warning indicators. Avoid interacting with this message.',
        indicators: [
          {
            id: 'url_brand_impersonation',
            title: "Potential 'HDFC' Brand Impersonation",
            severity: 'high',
            weight: 42,
            evidence: 'hdfc-kyc-update.top',
            explanation: 'Domain references HDFC outside its verified official domain hierarchy.',
          },
          {
            id: 'msg_account_suspension_threat',
            title: 'Account Suspension or KYC Threat',
            severity: 'high',
            weight: 38,
            evidence: 'netbanking has been suspended due to incomplete KYC',
            explanation: 'Threatens imminent account block to pressure immediate action.',
          },
        ],
        recommendations: [
          'Do not click embedded links or enter banking credentials.',
          'Verify KYC status directly inside your official bank mobile application.',
        ],
      },
      {
        scan_id: 'FS-DEMO-1042',
        timestamp: new Date(Date.now() - 1000 * 60 * 95).toISOString(),
        content_type: 'url',
        input_preview: 'https://bit.ly/3xClaimPrizeNow',
        risk_score: 49,
        risk_level: 'MEDIUM',
        summary: 'Moderate suspicion (49/100) based on 2 anomaly indicators. Verify independently before acting.',
        indicators: [
          {
            id: 'url_shortener',
            title: 'Masked Destination via URL Shortener',
            severity: 'medium',
            weight: 35,
            evidence: 'bit.ly',
            explanation: 'Shortened links hide the true destination domain until clicked.',
          },
          {
            id: 'url_credential_lure_tokens',
            title: 'Sensitive Action Keywords in Unverified URL',
            severity: 'low',
            weight: 16,
            evidence: 'claim',
            explanation: 'URL path contains reward/claim lure terminology.',
          },
        ],
        recommendations: [
          'Avoid entering personal data after following shortened links from unknown senders.',
        ],
      },
      {
        scan_id: 'FS-DEMO-1043',
        timestamp: new Date(Date.now() - 1000 * 60 * 48).toISOString(),
        content_type: 'url',
        input_preview: 'https://signin.aws.amazon.com/console',
        risk_score: 0,
        risk_level: 'LOW',
        summary: "Low static risk (0/100). Host 'signin.aws.amazon.com' matches a verified official domain hierarchy.",
        indicators: [],
        recommendations: [
          'Verify the root domain matches your intended service before entering credentials.',
        ],
      },
      {
        scan_id: 'FS-DEMO-1044',
        timestamp: new Date(Date.now() - 1000 * 60 * 22).toISOString(),
        content_type: 'message',
        input_preview: 'Congratulations! Selected for remote Software Intern role. Pay refundable registration fee of Rs 1,999 via UPI before 6 PM.',
        risk_score: 88,
        risk_level: 'HIGH',
        summary: 'High deception risk detected (88/100) across 3 warning indicators. Avoid interacting with this message.',
        indicators: [
          {
            id: 'msg_advance_fee_lure',
            title: 'Advance-Fee Internship, Job, or Prize Pattern',
            severity: 'high',
            weight: 50,
            evidence: 'internship + registration fee',
            explanation: 'Reputable employers do not demand refundable registration fees to confirm an offer.',
          },
          {
            id: 'msg_risky_payment_channel',
            title: 'Irreversible or High-Risk Payment Request',
            severity: 'medium',
            weight: 30,
            evidence: 'pay via UPI',
            explanation: 'Instant UPI transfers are difficult to recover once sent.',
          },
        ],
        recommendations: [
          'Do not pay registration or laptop security fees.',
          'Confirm any job offer through the company official careers portal.',
        ],
      },
    ];

    for (const s of demoScans) {
      insertScan.run(
        s.scan_id,
        s.timestamp,
        s.content_type,
        s.input_preview,
        s.risk_score,
        s.risk_level,
        s.summary,
        JSON.stringify(s.indicators),
        JSON.stringify(s.recommendations),
        'python_heuristic_engine',
        'local_sqlite',
        1
      );
    }
  }

  const reportCountRow = db.prepare('SELECT COUNT(*) as count FROM community_reports').get() as { count: number };
  if (reportCountRow.count === 0) {
    const insertReport = db.prepare(`
      INSERT OR IGNORE INTO community_reports (
        report_id, timestamp, category, content_type,
        target_preview, description, risk_level, risk_score,
        reporter_region, storage_backend, is_demo
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const demoReports = [
      {
        report_id: 'REP-DEMO-201',
        timestamp: new Date(Date.now() - 1000 * 60 * 180).toISOString(),
        category: 'Fake KYC Suspension',
        content_type: 'url',
        target_preview: 'http://hdfc-kyc-update.top/login',
        description: 'SMS claiming netbanking suspension within 24 hours unless PAN and card PIN are updated.',
        risk_level: 'HIGH',
        risk_score: 92,
        reporter_region: 'Demo Sample · Mumbai',
      },
      {
        report_id: 'REP-DEMO-202',
        timestamp: new Date(Date.now() - 1000 * 60 * 110).toISOString(),
        category: 'Internship Fee Scam',
        content_type: 'message',
        target_preview: 'Remote Software Intern offer asking Rs 1,999 refundable deposit via UPI',
        description: 'Fake HR recruiter messaging university students with urgent evening deadline.',
        risk_level: 'HIGH',
        risk_score: 88,
        reporter_region: 'Demo Sample · Bengaluru',
      },
      {
        report_id: 'REP-DEMO-203',
        timestamp: new Date(Date.now() - 1000 * 60 * 55).toISOString(),
        category: 'IP-Hosted Phishing Portal',
        content_type: 'url',
        target_preview: 'http://185.220.101.44/auth/login.php',
        description: 'Direct IP login link sent via WhatsApp posing as courier customs clearance.',
        risk_level: 'HIGH',
        risk_score: 85,
        reporter_region: 'Demo Sample · Singapore',
      },
    ];

    for (const r of demoReports) {
      insertReport.run(
        r.report_id,
        r.timestamp,
        r.category,
        r.content_type,
        r.target_preview,
        r.description,
        r.risk_level,
        r.risk_score,
        r.reporter_region,
        'local_sqlite',
        1
      );
    }
  }
}

seedDemonstrationBaseline();

interface EngineScanResult {
  scan_id: string;
  timestamp: string;
  content_type: 'url' | 'message';
  input_preview: string;
  risk_score: number;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH';
  summary: string;
  indicators: Array<{
    id: string;
    title: string;
    severity: 'low' | 'medium' | 'high';
    weight: number;
    evidence: string;
    explanation: string;
  }>;
  recommendations: string[];
  extracted_urls?: string[];
  url_metadata?: Record<string, unknown> | null;
  analysis_mode: string;
  storage_backend: string;
  limitations_note: string;
}

function runPythonFraudEngine(
  content: string,
  contentType: 'auto' | 'url' | 'message'
): Promise<EngineScanResult> {
  return new Promise((resolve, reject) => {
    const child = spawn('python3', ['-m', 'backend.fraud_engine'], {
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
    child.on('error', (err) => {
      reject(new Error(`Unable to start Python detection engine: ${err.message}`));
    });
    child.on('close', (code) => {
      if (code === 0) {
        try {
          const parsed = JSON.parse(stdout) as EngineScanResult;
          resolve(parsed);
        } catch (err) {
          reject(new Error(`Invalid JSON from Python engine: ${(err as Error).message}`));
        }
      } else {
        try {
          const errPayload = JSON.parse(stderr) as { error?: string };
          reject(new Error(errPayload.error || `Python engine exited with code ${code}`));
        } catch {
          reject(new Error(stderr || `Python engine exited with code ${code}`));
        }
      }
    });

    child.stdin.write(
      JSON.stringify({
        content,
        content_type: contentType,
        storage_backend: STORAGE_BACKEND,
      })
    );
    child.stdin.end();
  });
}

function getHistoryRows(limit = 25) {
  const safeLimit = Math.max(1, Math.min(100, Number(limit) || 25));
  const rows = db
    .prepare(
      `SELECT scan_id, timestamp, content_type, input_preview,
              risk_score, risk_level, summary, indicators_json,
              recommendations_json, analysis_mode, storage_backend, is_demo
       FROM scans
       ORDER BY is_demo ASC, timestamp DESC
       LIMIT ?`
    )
    .all(safeLimit) as Array<Record<string, unknown>>;

  return rows.map((row) => ({
    scan_id: String(row.scan_id),
    timestamp: String(row.timestamp),
    content_type: String(row.content_type) as 'url' | 'message',
    input_preview: String(row.input_preview),
    risk_score: Number(row.risk_score),
    risk_level: String(row.risk_level) as 'LOW' | 'MEDIUM' | 'HIGH',
    summary: String(row.summary),
    indicators: JSON.parse(String(row.indicators_json || '[]')),
    recommendations: JSON.parse(String(row.recommendations_json || '[]')),
    analysis_mode: String(row.analysis_mode),
    storage_backend: String(row.storage_backend),
    is_demo: Boolean(row.is_demo),
  }));
}

function getReportRows(limit = 25) {
  const safeLimit = Math.max(1, Math.min(100, Number(limit) || 25));
  const rows = db
    .prepare(
      `SELECT report_id, timestamp, category, content_type,
              target_preview, description, risk_level, risk_score,
              reporter_region, storage_backend, is_demo
       FROM community_reports
       ORDER BY is_demo ASC, timestamp DESC
       LIMIT ?`
    )
    .all(safeLimit) as Array<Record<string, unknown>>;

  return rows.map((row) => ({
    report_id: String(row.report_id),
    timestamp: String(row.timestamp),
    category: String(row.category),
    content_type: String(row.content_type),
    target_preview: String(row.target_preview),
    description: String(row.description),
    risk_level: String(row.risk_level) as 'LOW' | 'MEDIUM' | 'HIGH',
    risk_score: Number(row.risk_score),
    reporter_region: String(row.reporter_region),
    storage_backend: String(row.storage_backend),
    is_demo: Boolean(row.is_demo),
  }));
}

function buildDashboardStats() {
  const allScans = getHistoryRows(100);
  const allReports = getReportRows(100);
  const liveScans = allScans.filter((s) => !s.is_demo);
  const demoScans = allScans.filter((s) => s.is_demo);

  const highCount = allScans.filter((s) => s.risk_level === 'HIGH').length;
  const mediumCount = allScans.filter((s) => s.risk_level === 'MEDIUM').length;
  const lowCount = allScans.filter((s) => s.risk_level === 'LOW').length;

  const urlCount = allScans.filter((s) => s.content_type === 'url').length;
  const messageCount = allScans.filter((s) => s.content_type === 'message').length;

  const avgScore =
    allScans.length > 0
      ? Math.round(allScans.reduce((acc, s) => acc + s.risk_score, 0) / allScans.length)
      : 0;

  return {
    total_scans: allScans.length,
    live_scan_count: liveScans.length,
    demo_scan_count: demoScans.length,
    total_reports: allReports.length,
    live_report_count: allReports.filter((r) => !r.is_demo).length,
    high_risk_count: highCount,
    medium_risk_count: mediumCount,
    low_risk_count: lowCount,
    average_risk_score: avgScore,
    channel_split: {
      url: urlCount,
      message: messageCount,
    },
    storage_backend: STORAGE_BACKEND,
    has_demo_records: demoScans.length > 0,
  };
}

async function startServer(): Promise<void> {
  const app = express();
  app.use(express.json({ limit: '64kb' }));

  // Allow local Vite / dev origins cleanly without wildcard credential risks
  app.use((req: Request, res: Response, next: NextFunction) => {
    const origin = req.headers.origin;
    if (
      origin &&
      (origin.startsWith('http://localhost:') ||
        origin.startsWith('http://127.0.0.1:') ||
        origin === process.env.APP_URL)
    ) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');
    }
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  });

  const handleHealth = (_req: Request, res: Response) => {
    res.json({
      status: 'ok',
      service: 'fraudshield-express-python-bridge',
      storage_backend: STORAGE_BACKEND,
      engine: 'python_heuristic_engine',
      sqlite_path: path.basename(SQLITE_DB_PATH),
    });
  };

  const handleScan = async (req: Request, res: Response) => {
    try {
      const content = typeof req.body?.content === 'string' ? req.body.content.trim() : '';
      const rawType = typeof req.body?.content_type === 'string' ? req.body.content_type.toLowerCase() : 'auto';
      const contentType = rawType === 'url' || rawType === 'message' ? rawType : 'auto';

      if (!content) {
        res.status(400).json({ error: 'Please provide a URL or message to analyse.' });
        return;
      }
      if (content.length > 10000) {
        res.status(400).json({ error: 'Input exceeds the 10,000-character limit.' });
        return;
      }

      const result = await runPythonFraudEngine(content, contentType);
      result.storage_backend = STORAGE_BACKEND;

      db.prepare(`
        INSERT OR REPLACE INTO scans (
          scan_id, timestamp, content_type, input_preview,
          risk_score, risk_level, summary, indicators_json,
          recommendations_json, analysis_mode, storage_backend, is_demo
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
      `).run(
        result.scan_id,
        result.timestamp,
        result.content_type,
        result.input_preview,
        result.risk_score,
        result.risk_level,
        result.summary,
        JSON.stringify(result.indicators || []),
        JSON.stringify(result.recommendations || []),
        result.analysis_mode,
        STORAGE_BACKEND
      );

      res.json({ ...result, is_demo: false });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message || 'Scan failed.' });
    }
  };

  const handleCreateReport = async (req: Request, res: Response) => {
    try {
      const category = typeof req.body?.category === 'string' ? req.body.category.trim() : '';
      const targetPreview =
        typeof req.body?.target_preview === 'string'
          ? req.body.target_preview.trim()
          : typeof req.body?.content === 'string'
            ? req.body.content.trim()
            : '';
      const description = typeof req.body?.description === 'string' ? req.body.description.trim() : '';
      const reporterRegion =
        typeof req.body?.reporter_region === 'string' && req.body.reporter_region.trim()
          ? req.body.reporter_region.trim().slice(0, 60)
          : 'Community Submission';
      const rawType = typeof req.body?.content_type === 'string' ? req.body.content_type.toLowerCase() : 'auto';
      const contentType = rawType === 'url' || rawType === 'message' ? rawType : 'auto';

      if (!category || category.length < 2) {
        res.status(400).json({ error: 'Report category is required.' });
        return;
      }
      if (!targetPreview || targetPreview.length < 2) {
        res.status(400).json({ error: 'Suspicious URL or message excerpt is required.' });
        return;
      }
      if (!description || description.length < 4) {
        res.status(400).json({ error: 'Please include a short description of what happened.' });
        return;
      }

      const evaluation = await runPythonFraudEngine(targetPreview, contentType);
      const now = new Date().toISOString();
      const reportId = `REP-${now.slice(0, 10).replace(/-/g, '')}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;

      db.prepare(`
        INSERT INTO community_reports (
          report_id, timestamp, category, content_type,
          target_preview, description, risk_level, risk_score,
          reporter_region, storage_backend, is_demo
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
      `).run(
        reportId,
        now,
        category.slice(0, 80),
        evaluation.content_type,
        targetPreview.slice(0, 180),
        description.slice(0, 800),
        evaluation.risk_level,
        evaluation.risk_score,
        reporterRegion,
        STORAGE_BACKEND
      );

      res.status(201).json({
        report_id: reportId,
        timestamp: now,
        category: category.slice(0, 80),
        content_type: evaluation.content_type,
        target_preview: targetPreview.slice(0, 180),
        description: description.slice(0, 800),
        risk_level: evaluation.risk_level,
        risk_score: evaluation.risk_score,
        reporter_region: reporterRegion,
        storage_backend: STORAGE_BACKEND,
        is_demo: false,
      });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message || 'Unable to submit report.' });
    }
  };

  const handleGetReports = (req: Request, res: Response) => {
    const limit = Number(req.query.limit || 25);
    res.json({
      items: getReportRows(limit),
      storage_backend: STORAGE_BACKEND,
    });
  };

  const handleGetHistory = (req: Request, res: Response) => {
    const limit = Number(req.query.limit || 25);
    res.json({
      items: getHistoryRows(limit),
      storage_backend: STORAGE_BACKEND,
    });
  };

  const handleGetStats = (_req: Request, res: Response) => {
    res.json(buildDashboardStats());
  };

  // Primary /api/* routes plus direct /scan, /report, /reports, /history, /health aliases
  app.get('/api/health', handleHealth);
  app.get('/health', handleHealth);
  app.post('/api/scan', handleScan);
  app.post('/scan', handleScan);
  app.post('/api/report', handleCreateReport);
  app.post('/report', handleCreateReport);
  app.get('/api/reports', handleGetReports);
  app.get('/reports', handleGetReports);
  app.get('/api/history', handleGetHistory);
  app.get('/history', handleGetHistory);
  app.get('/api/stats', handleGetStats);

  initFundTokenSchemaAndFixtures(db);
  registerFundTokenRoutes(app, db);

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`FraudShield server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start FraudShield server:', err);
  process.exit(1);
});
