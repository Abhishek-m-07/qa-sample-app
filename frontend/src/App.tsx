import { Link, Navigate, Outlet, createBrowserRouter, useLocation } from 'react-router-dom';

import { useAuth } from './auth';
import { ScanDetailPage } from './pages/ScanDetailPage';
import { ScansPage } from './pages/ScansPage';
import { SignInPage } from './pages/SignInPage';

function RequireAuth() {
  const { session } = useAuth();
  const location = useLocation();
  if (!session) {
    return <Navigate to="/signin" replace state={{ from: `${location.pathname}${location.search}` }} />;
  }
  return <Shell />;
}

function Shell() {
  const { signOut } = useAuth();
  return (
    <>
      <header className="topbar">
        <Link to="/scans" className="brand">
          Mini Gauntlet
        </Link>
        <nav aria-label="Main">
          <Link to="/scans">Scans</Link>
        </nav>
        <button type="button" className="signout" onClick={() => signOut()}>
          Sign out
        </button>
      </header>
      <main id="main" className="container">
        <Outlet />
      </main>
    </>
  );
}

export const router = createBrowserRouter([
  { path: '/signin', element: <SignInPage /> },
  {
    element: <RequireAuth />,
    children: [
      { index: true, element: <Navigate to="/scans" replace /> },
      { path: 'scans', element: <ScansPage /> },
      { path: 'scans/:scanId', element: <ScanDetailPage /> },
    ],
  },
]);
