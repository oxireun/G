import React, { useState, useEffect, lazy, Suspense } from "react";
import GlowBackground from "./components/GlowBackground";
import CreditGateView from "./components/CreditGateView";

const AdminDashboard = lazy(() => import("./components/AdminDashboard"));

export default function App() {
  const [authChecked, setAuthChecked] = useState(false);
  const [isAdmin, setIsAdmin] = useState(false);
  const [isSiteLocked, setIsSiteLocked] = useState(false);

  // Direct Admin Login States
  const [loginName, setLoginName] = useState("");
  const [loginPassword, setLoginPassword] = useState("");
  const [loginLoading, setLoginLoading] = useState(false);
  const [loginError, setLoginError] = useState<string | null>(null);

  const handleDirectLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!loginName.trim() || !loginPassword) return;
    setLoginLoading(true);
    setLoginError(null);
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          login: loginName.trim(),
          password: loginPassword
        })
      });
      const data = await res.json();
      if (res.ok && data.success && data.isAdmin) {
        setLoginName("");
        setLoginPassword("");
        setIsAdmin(true);
        setIsSiteLocked(false);
      } else if (res.status === 403 || data.error === "nope") {
        setLoginName("");
        setLoginPassword("");
        setIsAdmin(false);
        setIsSiteLocked(true);
      } else {
        setLoginError(data.error || "Invalid credentials.");
      }
    } catch {
      setLoginError("Connection failed.");
    } finally {
      setLoginLoading(false);
    }
  };

  const checkCurrentUser = async () => {
    try {
      const res = await fetch("/api/auth/me", {
        credentials: "include"
      });
      if (res.ok) {
        const data = await res.json();
        if (data.authenticated && data.isAdmin) {
          setIsAdmin(true);
          setIsSiteLocked(false);
        } else if (data.locked) {
          setIsAdmin(false);
          setIsSiteLocked(true);
        } else {
          setIsAdmin(false);
          setIsSiteLocked(false);
        }
      } else {
        setIsAdmin(false);
      }
    } catch {
      setIsAdmin(false);
    } finally {
      setAuthChecked(true);
    }
  };

  useEffect(() => {
    try {
      localStorage.removeItem("auth_token");
      sessionStorage.removeItem("auth_token");
    } catch {
      // ignore
    }
    checkCurrentUser();
  }, []);

  const handleLogout = async () => {
    try {
      await fetch("/api/auth/logout", {
        method: "POST",
        credentials: "include"
      });
    } catch {
      // ignore
    }
    setIsAdmin(false);
    setIsSiteLocked(false);
  };

  if (!authChecked) {
    return <div className="min-h-screen bg-[#0d0214]" />;
  }

  if (isSiteLocked && !isAdmin) {
    return <CreditGateView />;
  }

  if (!isAdmin) {
    return (
      <div className="min-h-screen text-white font-sans flex flex-col items-center justify-center p-4 relative selection:bg-pink-500 selection:text-white bg-[#0d0214]">
        <GlowBackground />

        <div className="w-full max-w-sm bg-[#130724]/95 p-8 rounded-2xl border border-white/10 shadow-2xl space-y-6 relative z-10">
          <div className="text-center">
            <h1 className="text-2xl font-bold font-mono tracking-wider text-pink-400 uppercase">Login</h1>
          </div>

          {loginError && (
            <div className="p-3 rounded-xl bg-rose-950/60 border border-rose-500/30 text-rose-300 text-xs text-center font-mono">
              {loginError}
            </div>
          )}

          <form onSubmit={handleDirectLogin} className="space-y-4">
            <div className="space-y-1.5">
              <label className="text-xs font-semibold text-gray-400 block font-mono">User Name</label>
              <input
                type="text"
                required
                placeholder="User Name"
                value={loginName}
                onChange={(e) => setLoginName(e.target.value)}
                className="w-full bg-[#0d0214] border border-white/10 focus:border-pink-500 rounded-xl px-4 py-2.5 text-xs text-white outline-none transition-all placeholder:text-gray-600 font-mono"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-semibold text-gray-400 block font-mono">Password</label>
              <input
                type="password"
                required
                placeholder="Password"
                value={loginPassword}
                onChange={(e) => setLoginPassword(e.target.value)}
                className="w-full bg-[#0d0214] border border-white/10 focus:border-pink-500 rounded-xl px-4 py-2.5 text-xs text-white outline-none transition-all placeholder:text-gray-600 font-mono"
              />
            </div>

            <button
              type="submit"
              disabled={loginLoading}
              className="w-full py-3 bg-gradient-to-r from-pink-600 to-purple-600 rounded-xl text-xs font-bold uppercase tracking-wider text-white shadow-lg shadow-pink-500/25 hover:brightness-110 active:scale-95 transition-all cursor-pointer font-mono"
            >
              {loginLoading ? "..." : "Login"}
            </button>
          </form>
        </div>
      </div>
    );
  }

  return (
    <Suspense fallback={<div className="min-h-screen bg-[#0d0214] flex items-center justify-center font-mono text-pink-400">Loading...</div>}>
      <AdminDashboard onLogout={handleLogout} />
    </Suspense>
  );
}
