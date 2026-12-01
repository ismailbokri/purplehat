import { Link } from 'react-router-dom';
import Logo from './Logo.jsx';
import ThemeToggle from './ThemeToggle.jsx';

/** Page frame shared by Log in and Register. */
export default function AuthShell({ title, subtitle, wide = false, children }) {
  return (
    <div className="auth-page">
      <header className="auth-topbar">
        <Link to="/" className="brand" aria-label="PurpleHat home"><Logo /></Link>
        <ThemeToggle />
      </header>
      <main className={`auth-card${wide ? ' auth-card-wide' : ''}`}>
        <h1 className="auth-heading">{title}</h1>
        <p className="auth-subhead">{subtitle}</p>
        {children}
      </main>
    </div>
  );
}
