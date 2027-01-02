import { useEffect, useState } from 'react';
import { LogOut, Play, RefreshCw } from 'lucide-react';
import api from '../api';
import { useNavigate } from 'react-router-dom';

export default function Dashboard({ user, onLogout }) {
  const navigate = useNavigate();
  const [scans, setScans] = useState([]);
  const [targetUrl, setTargetUrl] = useState('http://localhost:8081');
  const [consentConfirmed, setConsentConfirmed] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const canScan = ['Owner', 'Admin', 'Security Analyst'].includes(user?.role);

  const fetchScans = async () => {
    try {
      const { data } = await api.get('/scans');
      setScans(data.scans || []);
    } catch (err) {
      setError(err.response?.data?.message || 'Failed to load scans');
    }
  };

  useEffect(() => {
    fetchScans();
  }, []);

  const handleStartScan = async (e) => {
    e.preventDefault();
    setMessage('');
    setError('');
    setLoading(true);
    try {
      const { data } = await api.post('/scans', {
        targetUrl,
        consentConfirmed,
      });
      setMessage(`Scan queued for ${data.scan.targetUrl}`);
      setConsentConfirmed(false);
      fetchScans();
    } catch (err) {
      setError(err.response?.data?.message || 'Could not queue scan');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={styles.page}>
      <header style={styles.header}>
        <div>
          <h1 style={{ margin: 0, fontSize: '20px' }}>
            Vulnerability Assessment Platform
          </h1>
          <div style={{ fontSize: '13px', color: '#444' }}>
            {user?.name} ({user?.role}) — {user?.email}
          </div>
        </div>
        <button style={styles.outlineBtn} onClick={onLogout}>
          <LogOut size={15} /> Logout
        </button>
      </header>

      <main style={styles.main}>
        <section style={styles.card}>
          <h2 style={styles.sectionTitle}>Launch New DAST Scan</h2>
          {!canScan ? (
            <p style={{ fontSize: '14px', margin: 0 }}>
              Your role ({user?.role}) has read-only access and cannot trigger scans.
            </p>
          ) : (
            <form onSubmit={handleStartScan} style={styles.form}>
              <input
                style={styles.input}
                type="url"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                placeholder="http://localhost:8081"
                required
              />
              <label style={styles.checkboxLabel}>
                <input
                  type="checkbox"
                  checked={consentConfirmed}
                  onChange={(e) => setConsentConfirmed(e.target.checked)}
                />
                I confirm I have explicit authorisation to scan this whitelisted target.
              </label>
              <div>
                <button
                  type="submit"
                  style={styles.primaryBtn}
                  disabled={loading || !consentConfirmed}
                >
                  <Play size={14} /> {loading ? 'Queueing...' : 'Queue Scan'}
                </button>
              </div>
            </form>
          )}
          {message && <div style={styles.notice}>{message}</div>}
          {error && <div style={styles.error}>{error}</div>}
        </section>

        <section style={styles.card}>
          <div style={styles.tableHeader}>
            <h2 style={styles.sectionTitle}>Scan History ({scans.length})</h2>
            <button style={styles.outlineBtn} onClick={fetchScans}>
              <RefreshCw size={14} /> Refresh
            </button>
          </div>
          {scans.length === 0 ? (
            <p style={{ fontSize: '14px', color: '#444' }}>
              No scans queued yet.
            </p>
          ) : (
            <table style={styles.table}>
              <thead>
                <tr>
                  <th style={styles.th}>Target URL</th>
                  <th style={styles.th}>Status</th>
                  <th style={styles.th}>Initiated By</th>
                  <th style={styles.th}>Created</th>
                </tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr
                    key={s._id}
                    onClick={() => navigate(`/scans/${s._id}`)}
                    className="cursor-pointer hover:bg-gray-100"
                  >
                    <td style={styles.td}>{s.targetUrl}</td>
                    <td style={styles.td}>{s.status}</td>
                    <td style={styles.td}>
                      {s.initiatedBy?.name || '—'}
                    </td>
                    <td style={styles.td}>
                      {new Date(s.createdAt).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      </main>
    </div>
  );
}

const styles = {
  page: {
    minHeight: '100vh',
    backgroundColor: '#f5f5f5',
    fontFamily: 'system-ui, sans-serif',
    color: '#000',
  },
  header: {
    display: 'flex',
    justifyContent: 'space-between',
    alignItems: 'center',
    padding: '16px 28px',
    backgroundColor: '#fff',
    borderBottom: '1px solid #000',
  },
  main: {
    maxWidth: '960px',
    margin: '24px auto',
    padding: '0 16px',
    display: 'flex',
    flexDirection: 'column',
    gap: '20px',
  },
  card: {
    backgroundColor: '#fff',
    border: '1px solid #000',
    padding: '20px',
  },
  sectionTitle: { margin: '0 0 12px 0', fontSize: '16px' },
  form: { display: 'flex', flexDirection: 'column', gap: '12px' },
  input: {
    padding: '9px 10px',
    border: '1px solid #000',
    fontSize: '14px',
  },
  checkboxLabel: {
    display: 'flex',
    alignItems: 'center',
    gap: '8px',
    fontSize: '13px',
  },
  primaryBtn: {
    display: 'inline-flex',
    alignItems: 'center',
    gap: '6px',
    padding: '9px 14px',
    backgroundColor: '#000',
    color: '#fff',
    border: '1px solid #000',
    cursor: 'pointer',
    fontWeight: 600,
  },
  outlineBtn: {
    display: 'inline-flex',
    alignItems: 'center',
    gap: '6px',
    padding: '7px 12px',
    backgroundColor: '#fff',
    color: '#000',
    border: '1px solid #000',
    cursor: 'pointer',
    fontSize: '13px',
  },
  tableHeader: {
    display: 'flex',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginBottom: '10px',
  },
  table: { width: '100%', borderCollapse: 'collapse', fontSize: '14px' },
  th: {
    textAlign: 'left',
    borderBottom: '2px solid #000',
    padding: '8px',
  },
  td: {
    borderBottom: '1px solid #ccc',
    padding: '8px',
  },
  notice: {
    marginTop: '12px',
    padding: '8px 10px',
    border: '1px solid #000',
    backgroundColor: '#f0f0f0',
    fontSize: '13px',
  },
  error: {
    marginTop: '12px',
    padding: '8px 10px',
    border: '1px solid #000',
    backgroundColor: '#e5e5e5',
    fontSize: '13px',
  },
};