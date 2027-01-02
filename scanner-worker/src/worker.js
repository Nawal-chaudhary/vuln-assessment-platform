import 'dotenv/config';
import crypto from 'crypto';
import mongoose from 'mongoose';
import { Worker } from 'bullmq';
import { crawlTarget } from './crawler.js';
import { runHeadersAndCryptoChecks } from './checks/headersAndCrypto.js';
import { runSupplyChainChecks } from './checks/supplyChain.js';
import { runInjectionAndAccessChecks } from './checks/injectionAndAccess.js';

await mongoose.connect(process.env.MONGO_URI);
console.log('Scanner Worker connected to MongoDB');

const Scan = mongoose.model('Scan', new mongoose.Schema({}, { strict: false }));
const Finding = mongoose.model('Finding', new mongoose.Schema({}, { strict: false }));

function buildFingerprint(targetUrl, item) {
  const raw = `${new URL(targetUrl).origin}|${item.owaspCategory}|${item.title}|${item.endpoint}|${item.parameter}`;
  return crypto.createHash('sha256').update(raw).digest('hex').slice(0, 24);
}

const worker = new Worker(
  'dast-scans',
  async (job) => {
    const { scanId, targetUrl } = job.data;
    const scanObjectId = new mongoose.Types.ObjectId(scanId);
    const startedAt = new Date();
    console.log(`[Scan ${scanId}] Starting DAST scan on ${targetUrl}`);

    await Scan.findByIdAndUpdate(scanId, {
      status: 'running',
      progress: 10,
      currentStep: 'Crawling target pages and forms',
      startedAt,
    });

    const pages = await crawlTarget(targetUrl, 10);

    await Scan.findByIdAndUpdate(scanId, {
      progress: 35,
      currentStep: 'Checking security headers, TLS, and misconfigurations',
    });
    const headerFindings = await runHeadersAndCryptoChecks(targetUrl, pages[0]);

    await Scan.findByIdAndUpdate(scanId, {
      progress: 60,
      currentStep: 'Fingerprinting server and third-party components',
    });
    const supplyChainFindings = runSupplyChainChecks(targetUrl, pages);

    await Scan.findByIdAndUpdate(scanId, {
      progress: 80,
      currentStep: 'Running non-destructive injection & access probes',
    });
    const activeFindings = await runInjectionAndAccessChecks(pages);

    const rawFindings = [...headerFindings, ...supplyChainFindings, ...activeFindings];
    const summary = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    const currentFingerprints = new Set();

    for (const item of rawFindings) {
      const fingerprint = buildFingerprint(targetUrl, item);
      currentFingerprints.add(fingerprint);

      const sevKey = item.severity.toLowerCase();
      if (summary[sevKey] !== undefined) summary[sevKey]++;

      const existing = await Finding.findOne({ fingerprint }).sort({ createdAt: -1 });
      if (existing && existing.status === 'Fixed') {
        await Finding.findByIdAndUpdate(existing._id, {
          status: 'Re-opened',
          scanId: scanObjectId,
          $push: {
            statusHistory: {
              fromStatus: 'Fixed',
              toStatus: 'Re-opened',
              note: 'Vulnerability still detected during automated re-scan.',
              changedAt: new Date(),
            },
          },
        });
      } else if (existing) {
        await Finding.findByIdAndUpdate(existing._id, {
          scanId: scanObjectId,
        });
      } else {
        await Finding.create({
          scanId: scanObjectId,
          targetUrl,
          fingerprint,
          ...item,
          status: 'Open',
          statusHistory: [
            { toStatus: 'Open', note: 'Detected by DAST engine', changedAt: new Date() },
          ],
        });
      }
    }

    const originPrefix = new URL(targetUrl).origin;
    const fixedCandidates = await Finding.find({
      targetUrl: { $regex: `^${originPrefix}` },
      status: 'Fixed',
    });
    for (const candidate of fixedCandidates) {
      if (!currentFingerprints.has(candidate.fingerprint)) {
        await Finding.findByIdAndUpdate(candidate._id, {
          status: 'Verified',
          $push: {
            statusHistory: {
              fromStatus: 'Fixed',
              toStatus: 'Verified',
              note: 'Confirmed resolved by automated re-scan.',
              changedAt: new Date(),
            },
          },
        });
      }
    }

    const completedAt = new Date();
    await Scan.findByIdAndUpdate(scanId, {
      status: 'completed',
      progress: 100,
      currentStep: 'Completed',
      completedAt,
      durationMs: completedAt - startedAt,
      summary,
    });

    console.log(`[Scan ${scanId}] Completed with ${rawFindings.length} findings.`);
  },
  {
    connection: {
      host: process.env.REDIS_HOST || '127.0.0.1',
      port: Number(process.env.REDIS_PORT) || 6379,
    },
    concurrency: 5,
  }
);

worker.on('failed', async (job, err) => {
  console.error(`[Scan ${job?.data?.scanId}] Failed:`, err.message);
  if (job?.data?.scanId) {
    await Scan.findByIdAndUpdate(job.data.scanId, {
      status: 'failed',
      currentStep: `Failed: ${err.message}`,
    });
  }
});