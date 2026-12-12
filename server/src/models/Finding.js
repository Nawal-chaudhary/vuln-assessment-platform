import mongoose from 'mongoose';

const statusHistorySchema = new mongoose.Schema(
  {
    fromStatus: { type: String },
    toStatus: { type: String, required: true },
    changedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    note: { type: String },
    changedAt: { type: Date, default: Date.now },
  },
  { _id: false }
);

const commentSchema = new mongoose.Schema(
  {
    author: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    text: { type: String, required: true, trim: true },
    createdAt: { type: Date, default: Date.now },
  },
  { _id: true }
);

const findingSchema = new mongoose.Schema(
  {
    scanId: { type: mongoose.Schema.Types.ObjectId, ref: 'Scan', required: true },
    targetUrl: { type: String, required: true },
    fingerprint: { type: String, required: true, index: true },
    title: { type: String, required: true },
    owaspCategory: {
      type: String,
      enum: [
        'A01 Broken Access Control',
        'A02 Security Misconfiguration',
        'A03 Software Supply Chain Failures',
        'A04 Cryptographic Failures',
        'A05 Injection',
      ],
      required: true,
    },
    cweId: { type: String, required: true },
    severity: {
      type: String,
      enum: ['Critical', 'High', 'Medium', 'Low', 'Info'],
      required: true,
    },
    endpoint: { type: String, required: true },
    parameter: { type: String, default: '' },
    evidence: { type: String, required: true },
    remediation: { type: String, required: true },
    status: {
      type: String,
      enum: ['Open', 'Under Review', 'In Progress', 'Fixed', 'Verified', 'Closed', 'Re-opened'],
      default: 'Open',
    },
    assignee: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
    statusHistory: [statusHistorySchema],
    comments: [commentSchema],
  },
  { timestamps: true }
);

export default mongoose.model('Finding', findingSchema);