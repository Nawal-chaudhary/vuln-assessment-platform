import express from 'express';
import Finding from '../models/Finding.js';
import { protect } from '../middleware/auth.js';

const router = express.Router();

// GET /api/findings/:id — fetch full finding details
router.get('/:id', protect, async (req, res) => {
  try {
    const finding = await Finding.findById(req.params.id)
      .populate('assignee', 'name email role')
      .populate('statusHistory.changedBy', 'name email')
      .populate('comments.author', 'name email role');

    if (!finding) {
      return res.status(404).json({ message: 'Finding not found' });
    }
    res.json({ finding });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// PATCH /api/findings/:id/status — update status & log statusHistory
router.patch('/:id/status', protect, async (req, res) => {
  try {
    const { status, note } = req.body;
    const allowed = [
      'Open',
      'Under Review',
      'In Progress',
      'Fixed',
      'Verified',
      'Closed',
      'Re-opened',
    ];
    if (!allowed.includes(status)) {
      return res.status(400).json({ message: 'Invalid status value.' });
    }

    const finding = await Finding.findById(req.params.id);
    if (!finding) {
      return res.status(404).json({ message: 'Finding not found' });
    }

    const fromStatus = finding.status;
    if (fromStatus === status && !note?.trim()) {
      return res.json({ finding });
    }
    finding.status = status;
    finding.statusHistory.push({
      fromStatus,
      toStatus: status,
      changedBy: req.user._id,
      note: note || `Status changed from ${fromStatus} to ${status}`,
      changedAt: new Date(),
    });

    await finding.save();
    res.json({ finding });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// POST /api/findings/:id/comments — add a triage note
router.post('/:id/comments', protect, async (req, res) => {
  try {
    const { text } = req.body;
    if (!text || !text.trim()) {
      return res.status(400).json({ message: 'Comment text is required.' });
    }

    const finding = await Finding.findById(req.params.id);
    if (!finding) {
      return res.status(404).json({ message: 'Finding not found' });
    }

    finding.comments.push({
      author: req.user._id,
      text: text.trim(),
      createdAt: new Date(),
    });

    await finding.save();
    await finding.populate('comments.author', 'name email role');
    res.status(201).json({ finding });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

export default router;