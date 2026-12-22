import { useCallback, useEffect, useMemo, useState } from "react";
import { NavLink, Navigate, Route, Routes } from "react-router-dom";
import { api, setCsrf, setUnauthorizedHandler } from "./api";
import { AuthContext, roleAtLeast } from "./auth";
import type { Me, Role } from "./types";
import Login from "./pages/Login";
import Dashboard from "./pages/Dashboard";
import Events from "./pages/Events";
import Rules from "./pages/Rules";
import Access from "./pages/Access";
import Policy from "./pages/Policy";
import Tester from "./pages/Tester";
import Gateways from "./pages/Gateways";
import History from "./pages/History";
import Users from "./pages/Users";
import Audit from "./pages/Audit";
import Account from "./pages/Account";

export default function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);

  useEffect(() => {
    api.get<Me>("/auth/me").then(
      (m) => setMe(m.stage === "AUTHENTICATED" ? m : null),
      () => setMe(null),
    );
    setUnauthorizedHandler(() => setMe(null));
  }, []);

  const signOut = useCallback(() => {
    api.post("/auth/logout").finally(() => {
      setCsrf("");
      setMe(null);
    });
  }, []);

  const auth = useMemo(
    () => (me ? { me, can: (r: Role) => roleAtLeast(me.role, r), signOut, refresh: setMe } : null),
    [me, signOut],
  );

  if (me === undefined) return <div className="empty">Loading…</div>;
  if (!auth || me === null) return <Login onSignedIn={setMe} />;
  if (me.mustChangePassword) return <Login onSignedIn={setMe} forcePasswordChange />;

  return (
    <AuthContext.Provider value={auth}>
      <div className="shell">
        <nav className="side" aria-label="Main">
          <div className="brand"><img src="/favicon.svg" alt="" />Zero Trust Gateway</div>
          <NavLink to="/" end>Dashboard</NavLink>
          <NavLink to="/events">Events</NavLink>
          <div className="group">Protection</div>
          <NavLink to="/policy">Policy</NavLink>
          <NavLink to="/rules">Rules</NavLink>
          <NavLink to="/access">IP access &amp; bans</NavLink>
          <NavLink to="/tester">Request tester</NavLink>
          <div className="group">System</div>
          <NavLink to="/gateways">Gateways</NavLink>
          <NavLink to="/history">Config history</NavLink>
          {auth.can("ADMIN") && <NavLink to="/users">Users</NavLink>}
          {auth.can("ADMIN") && <NavLink to="/audit">Audit log</NavLink>}
          <div className="spacer" />
          <NavLink to="/account">Account</NavLink>
          <div className="me">
            Signed in as <strong>{me.username}</strong> ({me.role.toLowerCase()})
            <div><button className="ghost small" onClick={signOut}>Sign out</button></div>
          </div>
        </nav>
        <main className="main">
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/events" element={<Events />} />
            <Route path="/events/:id" element={<Events />} />
            <Route path="/policy" element={<Policy />} />
            <Route path="/rules" element={<Rules />} />
            <Route path="/access" element={<Access />} />
            <Route path="/tester" element={<Tester />} />
            <Route path="/gateways" element={<Gateways />} />
            <Route path="/history" element={<History />} />
            {auth.can("ADMIN") && <Route path="/users" element={<Users />} />}
            {auth.can("ADMIN") && <Route path="/audit" element={<Audit />} />}
            <Route path="/account" element={<Account />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </main>
      </div>
    </AuthContext.Provider>
  );
}
