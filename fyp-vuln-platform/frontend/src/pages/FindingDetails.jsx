import { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import api from '../api';

const STATUS_OPTIONS = [
  'Open',
  'Under Review',
  'In Progress',
  'Fixed',
  'Verified',
  'Closed',
  'Re-opened',
];

export default function FindingDetails() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [finding, setFinding] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [newStatus, setNewStatus] = useState('Open');
  const [statusNote, setStatusNote] = useState('');
  const [savingStatus, setSavingStatus] = useState(false);

  const [commentText, setCommentText] = useState('');
  const [postingComment, setPostingComment] = useState(false);

  useEffect(() => {
    const fetchFinding = async () => {
      try {
        setLoading(true);
        const res = await api.get(`/findings/${id}`);
        setFinding(res.data.finding);
        setNewStatus(res.data.finding.status || 'Open');
      } catch (err) {
        setError(err.response?.data?.message || 'Failed to load finding details');
      } finally {
        setLoading(false);
      }
    };
    fetchFinding();
  }, [id]);

  const handleStatusUpdate = async (e) => {
    e.preventDefault();
    try {
      setSavingStatus(true);
      const res = await api.patch(`/findings/${id}/status`, {
        status: newStatus,
        note: statusNote,
      });
      setFinding(res.data.finding);
      setStatusNote('');
    } catch (err) {
      alert(err.response?.data?.message || 'Failed to update status');
    } finally {
      setSavingStatus(false);
    }
  };

  const handleAddComment = async (e) => {
    e.preventDefault();
    if (!commentText.trim()) return;
    try {
      setPostingComment(true);
      const res = await api.post(`/findings/${id}/comments`, {
        text: commentText,
      });
      setFinding(res.data.finding);
      setCommentText('');
    } catch (err) {
      alert(err.response?.data?.message || 'Failed to post comment');
    } finally {
      setPostingComment(false);
    }
  };

  if (loading) return <p className="p-8 text-sm">Loading finding details...</p>;
  if (error) return <p className="p-8 text-sm text-black font-medium">{error}</p>;
  if (!finding) return <p className="p-8 text-sm">Finding not found.</p>;

  return (
    <div className="max-w-5xl mx-auto p-6">
      <button
        onClick={() => navigate(finding.scanId ? `/scans/${finding.scanId}` : '/')}
        className="mb-4 px-3 py-1.5 text-sm border border-black bg-white hover:bg-black hover:text-white transition"
      >
        ← Back to Scan Details
      </button>

      {/* Main Details Card */}
      <div className="border border-black bg-white p-5 mb-6">
        <h1 className="text-xl font-bold mb-3">{finding.title || finding.type}</h1>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-sm mb-4">
          <p><span className="font-semibold">Severity:</span> {finding.severity}</p>
          <p><span className="font-semibold">Status:</span> {finding.status}</p>
          <p><span className="font-semibold">Endpoint:</span> {finding.endpoint || finding.targetUrl || '-'}</p>
          <p><span className="font-semibold">OWASP:</span> {finding.owaspCategory || 'N/A'}</p>
          <p><span className="font-semibold">CWE:</span> {finding.cweId || 'N/A'}</p>
          <p>
            <span className="font-semibold">Fingerprint:</span>{' '}
            <span className="font-mono text-xs">{finding.fingerprint || '-'}</span>
          </p>
        </div>

        {finding.evidence && (
          <div className="mt-4">
            <h3 className="text-sm font-semibold mb-1">Evidence</h3>
            <pre className="bg-gray-100 border border-gray-300 p-3 text-xs overflow-x-auto font-mono">
              {finding.evidence}
            </pre>
          </div>
        )}

        {finding.remediation && (
          <div className="mt-4">
            <h3 className="text-sm font-semibold mb-1">Remediation</h3>
            <p className="text-sm text-gray-800">{finding.remediation}</p>
          </div>
        )}
      </div>

      {/* Status Update Card */}
      <div className="border border-black bg-white p-5 mb-6">
        <h2 className="text-lg font-bold mb-3">Update Status</h2>
        <form onSubmit={handleStatusUpdate} className="flex flex-wrap gap-2 text-sm">
          <select
            value={newStatus}
            onChange={(e) => setNewStatus(e.target.value)}
            className="border border-black px-3 py-1.5 bg-white"
          >
            {STATUS_OPTIONS.map((opt) => (
              <option key={opt} value={opt}>{opt}</option>
            ))}
          </select>
          <input
            type="text"
            placeholder="Optional note (e.g. Fixed in PR #12)"
            value={statusNote}
            onChange={(e) => setStatusNote(e.target.value)}
            className="flex-1 min-w-[200px] border border-black px-3 py-1.5"
          />
          <button
            type="submit"
            disabled={savingStatus}
            className="px-4 py-1.5 border border-black bg-black text-white hover:bg-white hover:text-black transition"
          >
            {savingStatus ? 'Saving...' : 'Update'}
          </button>
        </form>
      </div>

      {/* Status History */}
      <div className="border border-black bg-white p-5 mb-6">
        <h2 className="text-lg font-bold mb-3">
          Status History ({finding.statusHistory?.length || 0})
        </h2>
        {!finding.statusHistory?.length ? (
          <p className="text-sm text-gray-700">No status changes recorded yet.</p>
        ) : (
          <ul className="space-y-2 text-sm">
            {finding.statusHistory.map((h, i) => (
              <li key={i} className="border-b border-gray-200 pb-2">
                <span className="font-semibold">
                  {h.fromStatus} → {h.toStatus}
                </span>
                {h.changedBy?.name ? ` by ${h.changedBy.name}` : ''}
                <span className="text-gray-600 text-xs ml-2">
                  ({new Date(h.changedAt).toLocaleString()})
                </span>
                {h.note && <p className="text-gray-800 mt-0.5">{h.note}</p>}
              </li>
            ))}
          </ul>
        )}
      </div>

      {/* Comments */}
      <div className="border border-black bg-white p-5">
        <h2 className="text-lg font-bold mb-3">
          Comments ({finding.comments?.length || 0})
        </h2>
        <form onSubmit={handleAddComment} className="flex gap-2 mb-4 text-sm">
          <input
            type="text"
            placeholder="Add a triage note or comment..."
            value={commentText}
            onChange={(e) => setCommentText(e.target.value)}
            className="flex-1 border border-black px-3 py-1.5"
          />
          <button
            type="submit"
            disabled={postingComment}
            className="px-4 py-1.5 border border-black bg-black text-white hover:bg-white hover:text-black transition"
          >
            {postingComment ? 'Posting...' : 'Post'}
          </button>
        </form>

        {!finding.comments?.length ? (
          <p className="text-sm text-gray-700">No comments yet.</p>
        ) : (
          <div className="space-y-3 text-sm">
            {finding.comments.map((c, i) => (
              <div key={i} className="border-t border-gray-200 pt-2">
                <span className="font-semibold">{c.author?.name || 'User'}</span>
                <span className="text-gray-600 text-xs ml-2">
                  {new Date(c.createdAt).toLocaleString()}
                </span>
                <p className="mt-1 text-gray-800">{c.text}</p>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}