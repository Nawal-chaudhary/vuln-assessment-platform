import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import api from '../api';

export default function Login({ onAuth }) {
  const [isRegister, setIsRegister] = useState(false);
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState('Security Analyst');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const navigate = useNavigate();

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const endpoint = isRegister ? '/auth/register' : '/auth/login';
      const payload = isRegister
        ? { name, email, password, role }
        : { email, password };

      const { data } = await api.post(endpoint, payload);
      localStorage.setItem('token', data.token);
      localStorage.setItem('user', JSON.stringify(data.user));
      onAuth(data.user);
      navigate('/');
    } catch (err) {
      setError(err.response?.data?.message || 'Authentication failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={styles.container}>
      <div style={styles.card}>
        <h2 style={{ marginTop: 0 }}>
          {isRegister ? 'Create Account' : 'Sign In'}
        </h2>
        <p style={styles.subtitle}>
          Vulnerability Assessment &amp; Management Platform
        </p>

        {error && <div style={styles.error}>{error}</div>}

        <form onSubmit={handleSubmit} style={styles.form}>
          {isRegister && (
            <>
              <label style={styles.label}>Full Name</label>
              <input
                style={styles.input}
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
              />

              <label style={styles.label}>Role</label>
              <select
                style={styles.input}
                value={role}
                onChange={(e) => setRole(e.target.value)}
              >
                <option value="Security Analyst">Security Analyst</option>
                <option value="Developer">Developer</option>
                <option value="Admin">Admin</option>
                <option value="Owner">Owner</option>
                <option value="Viewer">Viewer</option>
              </select>
            </>
          )}

          <label style={styles.label}>Email</label>
          <input
            style={styles.input}
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
          />

          <label style={styles.label}>Password</label>
          <input
            style={styles.input}
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
          />

          <button type="submit" style={styles.button} disabled={loading}>
            {loading ? 'Please wait...' : isRegister ? 'Register' : 'Login'}
          </button>
        </form>

        <button
          type="button"
          style={styles.toggle}
          onClick={() => {
            setIsRegister(!isRegister);
            setError('');
          }}
        >
          {isRegister
            ? 'Already have an account? Sign in'
            : 'Need an account? Register'}
        </button>
      </div>
    </div>
  );
}

const styles = {
  container: {
    minHeight: '100vh',
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    backgroundColor: '#f5f5f5',
    fontFamily: 'system-ui, sans-serif',
  },
  card: {
    width: '100%',
    maxWidth: '380px',
    padding: '28px',
    backgroundColor: '#ffffff',
    border: '1px solid #000000',
  },
  subtitle: { fontSize: '13px', color: '#444', marginBottom: '20px' },
  form: { display: 'flex', flexDirection: 'column', gap: '10px' },
  label: { fontSize: '13px', fontWeight: 600 },
  input: {
    padding: '9px 10px',
    border: '1px solid #000',
    fontSize: '14px',
  },
  button: {
    marginTop: '10px',
    padding: '10px',
    backgroundColor: '#000',
    color: '#fff',
    border: '1px solid #000',
    fontWeight: 600,
    cursor: 'pointer',
  },
  toggle: {
    marginTop: '14px',
    background: 'none',
    border: 'none',
    textDecoration: 'underline',
    cursor: 'pointer',
    fontSize: '13px',
    padding: 0,
  },
  error: {
    padding: '8px 10px',
    marginBottom: '12px',
    border: '1px solid #000',
    backgroundColor: '#eee',
    fontSize: '13px',
  },
};