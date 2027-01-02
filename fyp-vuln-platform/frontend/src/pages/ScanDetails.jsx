import { useEffect, useState } from 'react';
import { useParams, useNavigate, Link } from 'react-router-dom';
import api from '../api';

export default function ScanDetails() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [scan, setScan] = useState(null);
  const [findings, setFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    const fetchDetails = async () => {
      try {
        const res = await api.get(`/scans/${id}`);
        setScan(res.data.scan);
        setFindings(res.data.findings);
      } catch (err) {
        setError(err.response?.data?.message || 'Failed to load scan details');
      } finally {
        setLoading(false);
      }
    };
    fetchDetails();
  }, [id]);

  if (loading) return <p className="p-8 text-sm">Loading scan details...</p>;
  if (error) return <p className="p-8 text-sm text-black font-medium">{error}</p>;
  if (!scan) return <p className="p-8 text-sm">Scan not found.</p>;

  return (
    <div className="max-w-5xl mx-auto p-6">
      <button
        onClick={() => navigate('/')}
        className="mb-4 px-3 py-1.5 text-sm border border-black bg-white hover:bg-black hover:text-white transition"
      >
        ← Back to Dashboard
      </button>

      {/* Scan Metadata Card */}
      <div className="border border-black bg-white p-5 mb-6">
        <h1 className="text-xl font-bold mb-3">Scan Details</h1>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-sm">
          <p><span className="font-semibold">Target URL:</span> {scan.targetUrl}</p>
          <p><span className="font-semibold">Status:</span> {scan.status}</p>
          <p><span className="font-semibold">Initiated By:</span> {scan.initiatedBy?.name || 'Unknown'}</p>
          <p><span className="font-semibold">Created:</span> {new Date(scan.createdAt).toLocaleString()}</p>
        </div>
      </div>

      {/* Findings Table */}
      <div className="border border-black bg-white p-5">
        <h2 className="text-lg font-bold mb-3">Findings ({findings.length})</h2>
        {findings.length === 0 ? (
          <p className="text-sm text-gray-700">
            No findings recorded yet. Make sure scanner-worker has completed this scan.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm border-collapse">
              <thead>
                <tr className="border-b-2 border-black">
                  <th className="py-2 pr-4">Title</th>
                  <th className="py-2 pr-4">Severity</th>
                  <th className="py-2 pr-4">Endpoint</th>
                  <th className="py-2 pr-4">Status</th>
                  <th className="py-2">Fingerprint</th>
                </tr>
              </thead>
              <tbody>
                {findings.map((f) => (
                  <tr key={f._id} className="border-b border-gray-300">
                    <td className="py-2 pr-4 font-medium">
                      <Link
                        to={`/findings/${f._id}`}
                        className="underline hover:text-gray-600 transition"
                      >
                        {f.title || f.type}
                      </Link>
                    </td>
                    <td className="py-2 pr-4">{f.severity}</td>
                    <td className="py-2 pr-4">{f.endpoint || '-'}</td>
                    <td className="py-2 pr-4">{f.status || 'Open'}</td>
                    <td className="py-2 font-mono text-xs">
                      {f.fingerprint ? `${f.fingerprint.slice(0, 12)}...` : '-'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}