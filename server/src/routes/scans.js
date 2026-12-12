import express from 'express';
import { Queue } from 'bullmq';
import Scan from '../models/Scan.js';
import Finding from '../models/Finding.js';
import AuditLog from '../models/AuditLog.js';
import { protect } from '../middleware/auth.js';
import { requireRole } from '../middleware/rbac.js';
import { validateTargetUrl } from '../utils/whitelist.js';

const router = express.Router();

const scanQueue = new Queue('dast-scans', {
  connection: {
    host: process.env.REDIS_HOST || '127.0.0.1',
    port: Number(process.env.REDIS_PORT) || 6379,
  },
});

router.post(
  '/',
  protect,
  requireRole('Owner', 'Admin', 'Security Analyst'),
  async (req, res) => {
    try {
      const { targetUrl, consentConfirmed } = req.body;

      if (consentConfirmed !== true) {
        return res.status(400).json({
          message: 'Explicit authorisation confirmation is required before scanning.',
        });
      }

      const check = validateTargetUrl(targetUrl);
      if (!check.valid) {
        await AuditLog.create({
          userId: req.user._id,
          action: 'SCAN_BLOCKED_WHITELIST',
          target: String(targetUrl || ''),
          ipAddress: req.ip,
          metadata: { reason: check.reason },
        });
        return res.status(403).json({ message: check.reason });
      }

      const scan = await Scan.create({
        targetUrl: check.normalizedUrl,
        initiatedBy: req.user._id,
        consentConfirmed: true,
        status: 'queued',
      });

      await scanQueue.add('run-dast', {
        scanId: scan._id.toString(),
        targetUrl: check.normalizedUrl,
      });

      await AuditLog.create({
        userId: req.user._id,
        action: 'SCAN_QUEUED',
        target: check.normalizedUrl,
        ipAddress: req.ip,
        metadata: { scanId: scan._id },
      });

      res.status(201).json({ scan });
    } catch (err) {
      res.status(500).json({ message: err.message });
    }
  }
);

router.get('/', protect, async (req, res) => {
  const scans = await Scan.find()
    .populate('initiatedBy', 'name email role')
    .sort({ createdAt: -1 });
  res.json({ scans });
});

router.get('/:id', protect, async (req, res) => {
  const scan = await Scan.findById(req.params.id).populate('initiatedBy', 'name email');
  if (!scan) return res.status(404).json({ message: 'Scan not found' });

  const findings = await Finding.find({ scanId: scan._id }).populate(
    'assignee',
    'name email role'
  );
  res.json({ scan, findings });
});

export default router;