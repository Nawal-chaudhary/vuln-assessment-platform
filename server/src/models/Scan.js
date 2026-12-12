import mongoose from 'mongoose';

const scanSchema = new mongoose.Schema(
  {
    targetUrl: { type: String, required: true },
    initiatedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    consentConfirmed: { type: Boolean, required: true },
    status: {
      type: String,
      enum: ['queued', 'running', 'completed', 'failed'],
      default: 'queued',
    },
    progress: { type: Number, default: 0, min: 0, max: 100 },
    currentStep: { type: String, default: 'Queued' },
    startedAt: { type: Date },
    completedAt: { type: Date },
    durationMs: { type: Number },
    summary: {
      critical: { type: Number, default: 0 },
      high: { type: Number, default: 0 },
      medium: { type: Number, default: 0 },
      low: { type: Number, default: 0 },
      info: { type: Number, default: 0 },
    },
  },
  { timestamps: true }
);

export default mongoose.model('Scan', scanSchema);