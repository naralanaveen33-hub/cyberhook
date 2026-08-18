import { useState } from "react";
import { Navigate } from "react-router-dom";
import { useAuth } from "@/store/auth";

export default function Login() {
  const { user, signIn, signUp } = useAuth();
  const [mode, setMode] = useState<"in" | "up">("in");
  const [email, setEmail] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (user) return <Navigate to="/" replace />;

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (mode === "in") await signIn(email, password);
      else await signUp(email, username, password);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sign-in failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-wrap">
      <form className="login-card" onSubmit={submit}>
        <h1 style={{ fontSize: 18, margin: "0 0 4px" }}>CyberSentinel</h1>
        <p className="faint" style={{ marginTop: 0 }}>
          Defensive security command centre
        </p>

        <div className="field">
          <label htmlFor="email">Email</label>
          <input id="email" type="email" value={email} required autoComplete="username"
                 onChange={(e) => setEmail(e.target.value)} />
        </div>

        {mode === "up" && (
          <div className="field">
            <label htmlFor="username">Username</label>
            <input id="username" value={username} required minLength={3}
                   onChange={(e) => setUsername(e.target.value)} />
          </div>
        )}

        <div className="field">
          <label htmlFor="password">Password</label>
          <input id="password" type="password" value={password} required
                 autoComplete={mode === "in" ? "current-password" : "new-password"}
                 onChange={(e) => setPassword(e.target.value)} />
          {mode === "up" && (
            <div className="faint">
              At least 12 characters, mixing at least three of: lowercase, uppercase, digit, symbol.
            </div>
          )}
        </div>

        {error && <div className="warn-box err" style={{ marginBottom: 12 }}>{error}</div>}

        <button className="primary" type="submit" disabled={busy} style={{ width: "100%" }}>
          {busy ? "Working…" : mode === "in" ? "Sign in" : "Create account"}
        </button>

        <button type="button" className="ghost" style={{ width: "100%", marginTop: 8 }}
                onClick={() => { setMode(mode === "in" ? "up" : "in"); setError(null); }}>
          {mode === "in" ? "Create an account" : "I already have an account"}
        </button>
      </form>
    </div>
  );
}
