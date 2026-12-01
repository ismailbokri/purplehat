import { Link, NavLink } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';
import Icon from './Icon.jsx';
import Logo from './Logo.jsx';
import ThemeToggle from './ThemeToggle.jsx';

export default function TopNav() {
  const { user, logout } = useAuth();
  const isAdmin = user?.role === 'admin';
  return (
    <header className="brand-bar">
      <Link to="/sessions" className="brand" aria-label="PurpleHat, go to sessions"><Logo /></Link>
      <nav className="brand-nav" aria-label="Main">
        <NavLink to="/overview">Overview</NavLink>
        <NavLink to="/sessions">Sessions</NavLink>
        <NavLink to="/news">News</NavLink>
        <NavLink to="/checklist">Checklist</NavLink>
      </nav>
      <div className="brand-bar-right">
        {user && (
          <span className="user-chip" title={user.email}>
            <span className="user-avatar" aria-hidden="true">{(user.email || '?')[0].toUpperCase()}</span>
            <span className="user-email">{user.email}</span>
            {isAdmin && <span className="user-role">admin</span>}
          </span>
        )}
        <ThemeToggle />
        <button className="btn btn-ghost logout-btn" onClick={logout} title="Log out">
          <Icon name="logout" size={17} />
          <span>Log out</span>
        </button>
      </div>
    </header>
  );
}
