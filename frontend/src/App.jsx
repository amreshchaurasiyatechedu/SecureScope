import { useEffect, useMemo, useRef, useState } from "react";

/** @typedef {import("./apiTypes").Scan} Scan */
/** @typedef {import("./apiTypes").ScanPage} ScanPage */
/** @typedef {import("./apiTypes").ScanSummary} ScanSummary */

const API = import.meta.env.VITE_API_BASE_URL || "";
async function csrfRequest(path, options = {}) {
  const csrfResponse = await fetch(`${API}/api/auth/csrf`, { credentials: "include" });
  const csrfData = await csrfResponse.json();
  if (!csrfResponse.ok || !csrfData.csrf_token) throw new Error("Could not verify this request. Refresh and try again.");
  return fetch(`${API}${path}`, {
    ...options,
    credentials: "include",
    headers: { ...options.headers, "X-CSRF-Token": csrfData.csrf_token },
  });
}

async function apiRequest(path, options = {}) {
  return fetch(`${API}${path}`, { ...options, credentials: "include" });
}

const APP_PATHS = [
  ["/app", "Overview", "grid"],
  ["/app/scans", "Scan history", "radar"],
  ["/app/findings", "Findings", "bug"],
  ["/app/reports", "Reports", "file"],
];
const ACCOUNT_PATHS = [
  ["/app/profile", "Profile", "users"],
  ["/app/account-security", "Account security", "shield"],
  ["/app/notifications", "Notifications", "bell"],
  ["/app/settings", "Settings", "settings"],
  ["/app/help", "Help & docs", "help"],
];
const ADMIN_PATHS = [
  ["/admin", "Admin overview", "grid"],
  ["/admin/users", "User management", "users"],
  ["/admin/health", "System health", "chart"],
  ["/admin/audit", "Audit log", "file"],
  ["/admin/contact", "Contact inbox", "help"],
];
const MARKETING_LINKS = [
  ["/features", "Features"],
  ["/how-it-works", "How it works"],
  ["/security", "Security"],
  ["/about", "About"],
];
const ICONS = {
  grid: "M4 4h6v6H4zm10 0h6v6h-6zM4 14h6v6H4zm10 0h6v6h-6z",
  radar: "M12 3a9 9 0 1 0 9 9M12 7a5 5 0 1 0 5 5M12 11v1h1M12 3v4",
  bug: "M8 9h8v7a4 4 0 0 1-8 0V9Zm4-5v5m-3-3 3 3 3-3M4 12h4m8 0h4M5 18l3-2m11 2-3-2",
  file: "M7 3h7l4 4v14H7V3Zm7 0v5h5M10 13h5m-5 4h5",
  users: "M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2m7-10a4 4 0 1 0 0-8 4 4 0 0 0 0 8Zm13 10v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75",
  chart: "M4 20V10m5 10V4m6 16v-7m5 7V7",
  settings: "M12 15.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7ZM19.4 15a1.7 1.7 0 0 0 .34 1.88l.06.06-1.82 1.82-.06-.06A1.7 1.7 0 0 0 16 18.36a1.7 1.7 0 0 0-1 .64l-.09.15V21h-6v-1.85L8.8 19a1.7 1.7 0 0 0-1-.64 1.7 1.7 0 0 0-1.88.34l-.06.06-1.82-1.82.06-.06A1.7 1.7 0 0 0 4.64 15 1.7 1.7 0 0 0 4 14H2v-4h2l.64-1a1.7 1.7 0 0 0-.54-1.94L4.04 7l1.82-1.82.06.06A1.7 1.7 0 0 0 7.8 5.64 1.7 1.7 0 0 0 9 5V3h6v2a1.7 1.7 0 0 0 1 .64 1.7 1.7 0 0 0 1.88-.34l.06-.06L19.76 7l-.06.06A1.7 1.7 0 0 0 19.36 9l.64 1h2v4h-2l-.6 1Z",
  bell: "M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9Zm-8 12h4",
  search: "m21 21-4.35-4.35M19 11a8 8 0 1 1-16 0 8 8 0 0 1 16 0Z",
  plus: "M12 5v14M5 12h14",
  shield: "M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Zm-4-11 2.5 2.5L16 8",
  chevron: "m9 18 6-6-6-6",
  arrow: "M5 12h14m-6-6 6 6-6 6",
  logout: "M10 17l5-5-5-5m5 5H3m11-9h5a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-5",
  check: "m5 12 4 4L19 7",
  clock: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20Zm0-14v4l3 2",
  help: "M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3m.1 4h.01M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0Z",
  lock: "M5 11h14v10H5zM8 11V7a4 4 0 1 1 8 0v4",
};

function Icon({ name, size = 18 }) {
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={ICONS[name] || ICONS.shield} /></svg>;
}

function Logo({ compact = false }) {
  return <a className="brand" href="/" aria-label="SecureScope home"><img src="/securescope-icon.svg" alt="" />{!compact && <span>SecureScope</span>}</a>;
}

function ShieldHero() {
  const [tilt, setTilt] = useState({ x: 0, y: 0 });
  function handlePointerMove(event) {
    if (event.pointerType === "touch") return;
    const bounds = event.currentTarget.getBoundingClientRect();
    setTilt({
      x: ((event.clientY - bounds.top) / bounds.height - 0.5) * -10,
      y: ((event.clientX - bounds.left) / bounds.width - 0.5) * 12,
    });
  }
  return (
    <div className="hero-stage" aria-hidden="true" onPointerMove={handlePointerMove} onPointerLeave={() => setTilt({ x: 0, y: 0 })} style={{ "--tilt-x": `${tilt.x}deg`, "--tilt-y": `${tilt.y}deg` }}>
      <div className="hero-grid" /><div className="hero-halo" /><div className="hero-orbit"><i /><i /></div>
      <div className="hero-shield">
        <svg viewBox="0 0 160 190" fill="none">
          <path d="M80 9 143 33v49c0 46-26 77-63 99C43 159 17 128 17 82V33L80 9Z" fill="url(#shield-fill)" stroke="url(#shield-stroke)" strokeWidth="2" />
          <path d="M80 24 130 43v39c0 37-19 62-50 82-31-20-50-45-50-82V43l50-19Z" stroke="rgba(247,147,30,.28)" />
          <circle cx="80" cy="90" r="31" stroke="#F7931E" strokeOpacity=".9" strokeWidth="2" /><circle cx="80" cy="90" r="18" fill="url(#core-fill)" />
          <path d="m72 90 6 6 12-14" stroke="#111111" strokeWidth="4" strokeLinecap="round" strokeLinejoin="round" />
          <defs><linearGradient id="shield-fill" x1="25" y1="13" x2="139" y2="171" gradientUnits="userSpaceOnUse"><stop stopColor="#8B0D0D" /><stop offset="1" stopColor="#111111" /></linearGradient><linearGradient id="shield-stroke" x1="20" y1="18" x2="144" y2="170" gradientUnits="userSpaceOnUse"><stop stopColor="#D71919" /><stop offset=".72" stopColor="#F04A20" /><stop offset="1" stopColor="#FFD43B" /></linearGradient><radialGradient id="core-fill"><stop stopColor="#FFD43B" /><stop offset=".55" stopColor="#F7931E" /><stop offset="1" stopColor="#D71919" /></radialGradient></defs>
        </svg>
      </div>
      <span className="hero-particle particle-one" /><span className="hero-particle particle-two" /><span className="hero-particle particle-three" />
    </div>
  );
}

function MarketingNav() {
  return (
    <header className="marketing-nav">
      <Logo />
      <nav aria-label="Main navigation">{MARKETING_LINKS.map(([href, label]) => <a key={href} href={href}>{label}</a>)}</nav>
      <div className="marketing-actions"><a className="nav-login" href="/login">Log in</a><a className="primary" href="/register">Create account<Icon name="arrow" size={16} /></a></div>
      <details className="mobile-menu"><summary>Menu</summary><div>{MARKETING_LINKS.map(([href, label]) => <a key={href} href={href}>{label}</a>)}<a href="/login">Log in</a><a href="/register">Create account</a></div></details>
    </header>
  );
}

function Footer() {
  return (
    <footer className="marketing-footer">
      <div className="footer-main"><div><Logo /><p>Security clarity for the websites you manage.</p></div><div className="footer-links"><a href="/features">Features</a><a href="/how-it-works">How it works</a><a href="/security">Security</a><a href="/contact">Contact</a><a href="/privacy">Privacy</a><a href="/terms">Terms</a></div></div>
      <div className="footer-bottom"><span>© {new Date().getFullYear()} SecureScope</span><span>Built for a clearer view of website security.</span></div>
    </footer>
  );
}

function DemoPreview() {
  return (
    <div className="demo-window" role="region" aria-label="Illustrative demo dashboard, not live security results">
      <div className="demo-top"><span className="demo-dots"><i /><i /><i /></span><span>DEMO WORKSPACE · ILLUSTRATIVE DATA</span><span className="demo-pill">Preview</span></div>
      <div className="demo-body">
        <div className="demo-side"><span className="demo-mark"><Icon name="shield" /></span><i /><i /><i /><i /></div>
        <div className="demo-content">
          <div className="demo-heading"><div><small>DEMO OVERVIEW</small><strong>Security snapshot</strong></div><span>Example only</span></div>
          <div className="demo-metrics"><div><small>Security score</small><strong>—</strong><em>Not assessed</em></div><div><small>Monitored assets</small><strong>0</strong><em>Demo workspace</em></div><div><small>Open findings</small><strong>0</strong><em>Example only</em></div></div>
          <div className="demo-placeholder"><Icon name="chart" size={18} /><span>Real results appear after a connected assessment.</span></div>
        </div>
      </div>
    </div>
  );
}

function LandingPage() {
  return (
    <div className="marketing-page">
      <MarketingNav />
      <main>
        <section className="landing-hero">
          <div className="hero-copy"><span className="hero-kicker"><i /> WEBSITE SECURITY, IN FOCUS</span><h1>See Your Security <span>Clearly.</span></h1><p>Understand URL reputation and website security posture in one calm, clear workspace. Find what needs attention without losing sight of the bigger picture.</p><div className="hero-actions"><a className="primary" href="/app/scans/new">Start Scanning<Icon name="arrow" /></a><a className="secondary" href="/features">Explore Features</a></div><small className="hero-note"><Icon name="lock" size={14} /> Private account features require sign in. Passive checks inspect response headers only.</small></div>
          <div className="hero-art"><ShieldHero /><div className="hero-art-label"><span className="live-dot" />Security overview <small>Clear signals. Thoughtful action.</small></div></div>
        </section>
        <section className="trust-strip"><span>Built around clear, actionable security visibility</span><span><Icon name="shield" /> Privacy-conscious by design</span><span><Icon name="check" /> No unsupported claims</span></section>
        <section className="section-block" id="features"><div className="section-intro"><span className="eyebrow">A clearer security workflow</span><h2>Know where to look next.</h2><p>Security work is easier when useful signals, context, and next steps live together.</p></div><div className="feature-grid">
          <FeatureCard icon="radar" title="URL reputation context" body="Reputation results require a separately configured provider; SecureScope does not label a clean response as proof that a URL is safe." />
          <FeatureCard icon="shield" title="Website security checks" body="Run a permitted, non-intrusive HTTP response-header check with strict public-host and same-host redirect limits." />
          <FeatureCard icon="chart" title="Findings that make sense" body="Group issues by severity, asset, and status so teams can focus on practical remediation." />
        </div></section>
        <section className="section-block steps-block" id="how-it-works"><div className="section-intro"><span className="eyebrow">How it works</span><h2>From asset to action.</h2><p>A transparent workflow keeps results understandable and under your control.</p></div><div className="steps-grid"><Step number="01" title="Attest your authorization" body="Choose a public website you own or are explicitly allowed to assess." /><Step number="02" title="Run a passive check" body="SecureScope sends a bounded HTTP HEAD request and observes response headers only." /><Step number="03" title="Review and resolve" body="Review evidence, limitations, and remediation guidance saved to your account." /></div></section>
        <section className="section-block demo-section" id="demo"><div className="section-intro"><span className="eyebrow">Product preview</span><h2>A workspace built for clarity.</h2><p>This is a labelled illustrative preview. It contains no customer or scan data.</p></div><DemoPreview /></section>
        <section className="section-block privacy-section" id="privacy"><div className="privacy-card"><div className="privacy-icon"><Icon name="lock" size={22} /></div><div><span className="eyebrow">Security & privacy</span><h2>Your data deserves clear boundaries.</h2><p>SecureScope keeps account-only views behind authentication. This public preview does not contact target websites; authenticated passive checks use one HTTP HEAD request and strict public-network restrictions. Review our <a href="/security">security approach</a> and <a href="/privacy">privacy notice</a>.</p></div></div></section>
        <section className="section-block faq-section"><div className="section-intro"><span className="eyebrow">Frequently asked</span><h2>Good questions, clear answers.</h2></div><div className="faq-list"><details><summary>Does the demo run a scan?</summary><p>No. The dashboard preview is illustrative and does not contain real scan data or contact target websites.</p></details><details><summary>Can I check any website?</summary><p>Only submit a public hostname you own or are explicitly authorized to assess. Private networks, IP literals, credentials, query strings, and cross-host redirects are blocked.</p></details><details><summary>Do I need an account?</summary><p>You can explore public product information without an account. Private dashboard and account features require sign in.</p></details></div></section>
        <section className="closing-cta"><div><span className="eyebrow">Start with clarity</span><h2>Bring your security work into focus.</h2><p>Create a workspace to explore SecureScope's account features.</p></div><a className="primary" href="/register">Create your account<Icon name="arrow" /></a></section>
      </main>
      <Footer />
    </div>
  );
}

function FeatureCard({ icon, title, body, headingLevel = 3 }) {
  const Heading = `h${headingLevel}`;
  return <article className="marketing-card"><span className="feature-icon"><Icon name={icon} size={20} /></span><Heading>{title}</Heading><p>{body}</p></article>;
}

function Step({ number, title, body }) {
  return <article className="step-card"><span>{number}</span><h3>{title}</h3><p>{body}</p></article>;
}

const CONTENT = {
  "/features": { eyebrow: "Product capabilities", title: "Security signals, with context.", description: "SecureScope provides account-owned passive HTTP response-header checks and a persisted remediation workflow. URL reputation requires a separately configured provider.", cards: [["URL reputation", "No reputation provider is configured by default; a clean response must never be treated as proof that a URL is safe."], ["Website assessment", "Run a permitted, non-intrusive public-host response-header check with strict redirect and network controls."], ["Findings workflow", "Prioritize, review, and export persisted observations with their evidence and limitations."]] },
  "/how-it-works": { eyebrow: "How it works", title: "A transparent path from asset to action.", description: "SecureScope keeps authorization, scope, and evidence visible throughout each non-intrusive response-header check.", cards: [["1. Attest authorization", "Only submit a public hostname you own or are authorized to assess."], ["2. Observe response headers", "A bounded HTTP HEAD request follows same-host redirects only; page content is not fetched."], ["3. Review evidence", "See the observed headers, timestamps, limitations, and remediation guidance."]] },
  "/security": { eyebrow: "Security & privacy", title: "Clear boundaries are a security feature.", description: "Private workspace views require authentication. The built-in assessment is deliberately limited to passive HTTP response headers; reputation providers and email delivery are not configured by default.", cards: [["Authentication", "Private application routes and scan/report records require a valid account session."], ["Explicit scope", "The requester attests authorization; only public hostnames and same-host redirects are permitted."], ["Honest status", "Missing headers are informational observations, not proof of compromise. Empty reputation data is not a clean bill of health."]] },
  "/about": { eyebrow: "About SecureScope", title: "A calmer view of website security.", description: "SecureScope is a cybersecurity monitoring and website security auditing product concept focused on making security posture easier to understand.", cards: [["Clarity", "Make security findings understandable to the people responsible for addressing them."], ["Context", "Show how and when a signal was collected instead of hiding its provenance."], ["Responsibility", "Keep authorization and privacy in the workflow, not in the fine print."]] },
};

function MarketingContent({ path }) {
  const item = CONTENT[path];
  return <div className="marketing-page"><MarketingNav /><main className="content-marketing"><div className="content-marketing-head"><span className="eyebrow">{item.eyebrow}</span><h1>{item.title}</h1><p>{item.description}</p></div><div className="feature-grid">{item.cards.map(([title, body], index) => <FeatureCard key={title} icon={["shield", "radar", "check"][index]} title={title} body={body} headingLevel={2} />)}</div><section className="content-next"><h2>Explore the workspace</h2><p>Private account features are available after you create an account or sign in.</p><a className="primary" href="/register">Create account<Icon name="arrow" /></a></section></main><Footer /></div>;
}

function ContactPage() {
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit(event) {
    event.preventDefault();
    setStatus("");
    setError("");
    setBusy(true);
    const form = new FormData(event.currentTarget);
    const formElement = event.currentTarget;
    try {
      const response = await fetch(`${API}/api/contact`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: form.get("name"), email: form.get("email"), message: form.get("message") }) });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Unable to submit your message.");
      setStatus("Your message was received. Thank you for the feedback.");
      formElement.reset();
    } catch (cause) {
      setError(cause.message === "Failed to fetch" ? "The contact service is unavailable right now. Please try again later." : cause.message);
    } finally { setBusy(false); }
  }
  return <div className="marketing-page"><MarketingNav /><main className="contact-content"><div><span className="eyebrow">Contact & feedback</span><h1>We’re listening.</h1><p>Share product feedback or ask a question. Your message is stored for the SecureScope team; no email is sent automatically.</p></div><form className="settings-form contact-form" onSubmit={submit}><label>Your name<input name="name" required minLength="2" maxLength="120" /></label><label>Email address<input name="email" type="email" required maxLength="255" /></label><label>Message<textarea name="message" required minLength="10" maxLength="4000" rows="6" /></label>{error && <p className="form-error" role="alert">{error}</p>}{status && <p className="inline-status" role="status">{status}</p>}<button className="primary" disabled={busy}>{busy ? "Sending…" : "Send feedback"}<Icon name="arrow" /></button></form></main><Footer /></div>;
}

function LegalPage({ type }) {
  const isPrivacy = type === "privacy";
  return <div className="marketing-page"><MarketingNav /><main className="legal-content"><a className="back-link" href="/">← Back to home</a><span className="eyebrow">SecureScope</span><h1>{isPrivacy ? "Privacy notice" : "Terms of use"}</h1><p className="legal-updated">Last updated: November 22, 2026</p>{isPrivacy ? <><h2>Information handled</h2><p>SecureScope stores account details needed to authenticate you, information you submit through contact forms, and application records needed to provide enabled features.</p><h2>Use of assessment data</h2><p>Authenticated passive checks send bounded HTTP HEAD requests to the submitted public hostname, following same-host redirects only, and save observed response headers and findings to your account. Do not submit targets you are not authorized to assess. URL reputation providers are not configured by default.</p><h2>Retention and questions</h2><p>Records remain in the configured application database until removed by the account owner or operator. Contact the SecureScope team using the feedback form for privacy requests.</p></> : <><h2>Authorized use</h2><p>You may use assessment features only for public websites you own or are explicitly authorized to assess. SecureScope requires the requester to attest authorization but does not independently verify domain ownership.</p><h2>Service availability</h2><p>The built-in assessment is limited to passive HTTP response-header observations. Reputation integrations and account recovery depend on services configured for the deployment.</p><h2>Responsible use</h2><p>You are responsible for confirming authorization and scope before initiating security work, and for complying with applicable laws and third-party terms.</p></>}</main><Footer /></div>;
}

function AuthScreen({ mode, onAuth }) {
  const [form, setForm] = useState({ name: "", email: "", password: "" });
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [loading, setLoading] = useState(false);
  const [cooldownUntil, setCooldownUntil] = useState(0);
  const [cooldownSeconds, setCooldownSeconds] = useState(0);
  const isLogin = mode === "login";

  useEffect(() => {
    if (!cooldownUntil) return undefined;
    const updateCountdown = () => {
      const seconds = Math.max(0, Math.ceil((cooldownUntil - Date.now()) / 1000));
      setCooldownSeconds(seconds);
      if (seconds === 0) setCooldownUntil(0);
    };
    updateCountdown();
    const timer = window.setInterval(updateCountdown, 250);
    return () => window.clearInterval(timer);
  }, [cooldownUntil]);

  async function submit(event) {
    event.preventDefault();
    setError("");
    setNotice("");
    setLoading(true);
    try {
      const response = await csrfRequest(`/api/auth/${mode}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(isLogin ? { email: form.email, password: form.password } : form),
      });
      const data = await response.json();
      if (!response.ok) {
        if (isLogin && response.status === 429) {
          const serverRetryAt = Date.parse(data.retry_at || "");
          const retrySeconds = Number(data.retry_after_seconds);
          if (Number.isFinite(serverRetryAt) && serverRetryAt > Date.now()) setCooldownUntil(serverRetryAt);
          else if (Number.isFinite(retrySeconds) && retrySeconds > 0) setCooldownUntil(Date.now() + retrySeconds * 1000);
        }
        throw new Error(typeof data.detail === "string" ? data.detail : "Unable to continue.");
      }
      if (data.email_verification_required) {
        setNotice("Check your email for the verification code, then enter it on the email verification page.");
        return;
      }
      onAuth(data.user);
      const next = new URLSearchParams(window.location.search).get("next");
      window.location.assign(next && /^\/(app|admin)(\/|$)/.test(next) ? next : "/app");
    } catch (cause) { setError(cause.message === "Failed to fetch" ? "The account service is unavailable. Please try again later." : cause.message); }
    finally { setLoading(false); }
  }
  const timerText = `${Math.floor(cooldownSeconds / 60)}:${String(cooldownSeconds % 60).padStart(2, "0")}`;
  return <main className="auth-page"><section className="auth-aside"><Logo /><ShieldHero /><div className="auth-proof"><span className="proof-check"><Icon name="radar" size={16} /></span><div><strong>Security, in clearer focus</strong><small>One workspace for your website security posture.</small></div></div></section><section className="auth-panel"><div className="auth-card"><div className="mobile-brand"><Logo /></div><p className="eyebrow">{isLogin ? "Welcome back" : "Create workspace"}</p><h1>{isLogin ? "Sign in to SecureScope" : "Start securing your assets"}</h1><p className="auth-subtitle">{isLogin ? "Access your security operations workspace." : "Create an account to explore private workspace features."}</p><form onSubmit={submit}>{!isLogin && <label>Full name<input required minLength="2" maxLength="120" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Alex Morgan" /></label>}<label>Email address<input required type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} placeholder="you@company.com" /></label><label>Password<input required type="password" minLength={isLogin ? 1 : 8} maxLength="128" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} placeholder="Enter your password" /></label>{error && <div className="form-error" role="alert">{error}</div>}{cooldownSeconds > 0 && <div className="cooldown-message" role="status">Login is temporarily unavailable. Try again in <strong>{timerText}</strong>.</div>}{notice && <div className="form-notice" role="status">{notice} <a href="/verify-email">Enter verification code</a></div>}<button className="primary auth-submit" disabled={loading || (isLogin && cooldownSeconds > 0)}>{loading ? "Please wait…" : isLogin && cooldownSeconds > 0 ? `Try again in ${timerText}` : isLogin ? "Sign in" : "Create account"}<Icon name="arrow" /></button></form>{isLogin && <p className="auth-forgot"><a href="/forgot-password">Forgot password?</a></p>}<p className="auth-switch">{isLogin ? "New to SecureScope?" : "Already have an account?"}{" "}<a href={isLogin ? "/register" : "/login"}>{isLogin ? "Create account" : "Sign in"}</a></p><p className="auth-legal">By continuing, you agree to our <a href="/terms">Terms</a> and <a href="/privacy">Privacy notice</a>.</p></div></section></main>;
}

function RecoveryPage({ reset = false }) {
  const [form, setForm] = useState({ email: "", code: "", password: "" });
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit(event) {
    event.preventDefault();
    setStatus("");
    setError("");
    setBusy(true);
    const endpoint = reset ? "/api/auth/password-reset/complete" : "/api/auth/password-reset/request";
    const payload = reset ? { code: form.code.trim(), password: form.password } : { email: form.email };
    try {
      const response = await csrfRequest(endpoint, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
      const data = await response.json();
      if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Unable to process this request.");
      setStatus(data.message || "Password updated. You can now sign in.");
      if (reset) setForm({ email: "", code: "", password: "" });
    } catch (cause) { setError(cause.message === "Failed to fetch" ? "The account service is unavailable." : cause.message); }
    finally { setBusy(false); }
  }
  const heading = reset ? "Choose a new password" : "Reset your password";
  return <div className="marketing-page"><MarketingNav /><main className="recovery-content"><div className="recovery-icon"><Icon name="lock" size={24} /></div><span className="eyebrow">Account access</span><h1>{heading}</h1><p>{reset ? "Enter the one-time code from your email and choose a new password. Codes expire and can only be used once." : "Enter your account email. If an eligible account exists, we’ll send a time-limited reset code."}</p><form className="settings-form recovery-form" onSubmit={submit}>{reset ? <><label>Reset code<input required autoComplete="one-time-code" minLength="20" maxLength="128" value={form.code} onChange={(e) => setForm({ ...form, code: e.target.value })} /></label><label>New password<input required type="password" autoComplete="new-password" minLength="8" maxLength="128" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} /></label></> : <label>Email address<input required type="email" autoComplete="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} /></label>}{error && <p className="form-error" role="alert">{error}</p>}{status && <p className="inline-status" role="status">{status}</p>}<button className="primary" disabled={busy}>{busy ? "Please wait…" : reset ? "Update password" : "Send reset code"}</button></form><div className="recovery-actions">{!reset && <a className="text-button" href="/reset-password">Enter a reset code</a>}<a className="secondary" href="/login">Return to sign in</a><a className="text-button" href="/contact">Contact SecureScope</a></div></main><Footer /></div>;
}

function EmailVerificationPage() {
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit(event) {
    event.preventDefault();
    setStatus("");
    setError("");
    setBusy(true);
    try {
      const response = await csrfRequest("/api/auth/verify-email", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code: code.trim() }) });
      const data = await response.json();
      if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Unable to verify this email.");
      setStatus("Email verified. You can now sign in.");
      setCode("");
    } catch (cause) { setError(cause.message === "Failed to fetch" ? "The account service is unavailable." : cause.message); }
    finally { setBusy(false); }
  }
  async function resend() {
    setError("");
    setStatus("");
    setBusy(true);
    try {
      const response = await csrfRequest("/api/auth/verification/resend", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email }) });
      const data = await response.json();
      if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Unable to send a verification code.");
      setStatus(data.message);
    } catch (cause) { setError(cause.message === "Failed to fetch" ? "The account service is unavailable." : cause.message); }
    finally { setBusy(false); }
  }
  return <div className="marketing-page"><MarketingNav /><main className="recovery-content"><div className="recovery-icon"><Icon name="mail" size={24} /></div><span className="eyebrow">Account access</span><h1>Verify your email</h1><p>Enter the one-time verification code sent to your email address.</p><form className="settings-form recovery-form" onSubmit={submit}><label>Verification code<input required autoComplete="one-time-code" minLength="20" maxLength="128" value={code} onChange={(e) => setCode(e.target.value)} /></label>{error && <p className="form-error" role="alert">{error}</p>}{status && <p className="inline-status" role="status">{status}</p>}<button className="primary" disabled={busy}>{busy ? "Please wait…" : "Verify email"}</button></form><div className="settings-form resend-form"><label>Email address<input required type="email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} /></label><button className="secondary" type="button" disabled={busy || !email} onClick={resend}>Resend verification code</button></div><div className="recovery-actions"><a className="secondary" href="/login">Return to sign in</a></div></main><Footer /></div>;
}

function Placeholder({ icon = "file", title, body, action, href }) {
  return <article className="panel empty-state"><div className="empty-icon"><Icon name={icon} size={28} /></div><h2>{title}</h2><p>{body}</p>{action && <a className="primary" href={href}>{action}<Icon name="arrow" size={16} /></a>}</article>;
}

function Dashboard({ user }) {
  const [summary, setSummary] = useState(/** @type {ScanSummary | null} */ (null));
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    apiRequest("/api/scans/summary")
      .then(async (response) => {
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || "Unable to load scan activity.");
        if (active) setSummary(data);
      })
      .catch((cause) => { if (active) setError(cause.message); });
    return () => { active = false; };
  }, []);
  const counts = summary?.severity_counts || { high: 0, medium: 0, low: 0, info: 0 };
  return (
    <div className="content overview">
      <div className="page-heading">
        <div><p className="eyebrow">Your account activity</p><h1>Welcome, {user?.name?.split(" ")[0] || "there"}</h1></div>
        <a className="primary" href="/app/scans/new"><Icon name="plus" />New security scan</a>
      </div>
      {error ? <div className="form-error" role="alert">{error}</div> : !summary ? (
        <div className="panel skeleton-panel" role="status" aria-label="Loading dashboard data"><i /><i /><i /></div>
      ) : (
        <>
          <div className="metrics-grid">
            <Metric icon="radar" label="Total scans" value={String(summary.total_scans)} note={`${summary.status_counts.queued + summary.status_counts.running} active`} />
            <Metric icon="shield" label="Distinct targets" value={String(summary.assets_count)} note="From your scan records" />
            <Metric icon="bug" label="Findings recorded" value={String(Object.values(counts).reduce((sum, count) => sum + count, 0))} note="Observations, not compromise proof" />
            <Metric icon="clock" label="Completed scans" value={String(summary.status_counts.completed)} note={`${summary.status_counts.failed} failed`} />
          </div>
          <div className="dashboard-grid">
            <article className="panel exposure-panel" aria-labelledby="findings-chart-title">
              <div className="panel-heading">
                <div><h2 id="findings-chart-title">Findings over time</h2><p>Daily observations from your saved scans</p></div>
                <span className="panel-tag">14 days</span>
              </div>
              {summary.total_scans ? (
                <div className="activity-chart" role="img" aria-label="Daily finding counts for the last fourteen days">
                  {summary.findings_over_time.map((day) => <div className="activity-day" key={day.date} title={`${day.date}: ${day.count} findings`}><span data-zero={day.count === 0 || undefined} style={{ height: `${Math.min(100, day.count * 18)}%` }} /><small>{day.date.slice(5)}</small></div>)}
                </div>
              ) : (
                <div className="chart-empty"><div className="chart-empty-icon"><Icon name="chart" size={24} /></div><strong>No scan activity yet</strong><span>When scans complete, persisted findings will appear here.</span></div>
              )}
              <details className="activity-data-details">
                <summary>View daily counts as a table</summary>
                <div className="data-table-wrap"><table className="data-table"><thead><tr><th scope="col">Date</th><th scope="col">Findings recorded</th></tr></thead><tbody>{summary.findings_over_time.map((day) => <tr key={day.date}><td>{day.date}</td><td>{day.count}</td></tr>)}</tbody></table></div>
              </details>
              <div className="severity-summary">{Object.entries(counts).map(([severity, count]) => <span key={severity}><i className={`severity-dot ${severity}`} />{severity}: <strong>{count}</strong></span>)}</div>
            </article>
            <article className="panel attention-panel" aria-labelledby="recent-activity-title">
              <div className="panel-heading">
                <div><h2 id="recent-activity-title">Recent activity</h2><p>Latest persisted scan records</p></div>
                <a className="text-button" href="/app/scans">View history</a>
              </div>
              {summary.recent_scans.length ? <ScanTable scans={summary.recent_scans} compact /> : (
                <div className="attention-empty"><span className="empty-check"><Icon name="radar" /></span><strong>No scans yet</strong><small>Start a permitted, non-intrusive response-header check.</small><a className="secondary" href="/app/scans/new">Start a scan</a></div>
              )}
            </article>
          </div>
          <article className="panel recent-panel" aria-labelledby="severity-total-title">
            <div className="panel-heading">
              <div><h2 id="severity-total-title">Severity totals</h2><p>All counts come from your persisted findings</p></div>
              <a className="text-button" href="/app/findings">View findings</a>
            </div>
            <div className="severity-cards">{Object.entries(counts).map(([severity, count]) => <div className={`severity-card ${severity}`} key={severity}><span>{severity}</span><strong>{count}</strong></div>)}</div>
            <p className="scan-disclaimer">The available check only observes HTTP response headers. A missing header is a configuration observation; it does not mean a site is compromised.</p>
          </article>
        </>
      )}
    </div>
  );
}

function ScanStatus({ status }) {
  return <span className={`scan-status ${status || "unknown"}`}><i />{status || "unknown"}</span>;
}

/** @param {{ scans: Scan[], compact?: boolean }} props */
function ScanTable({ scans, compact = false }) {
  return <div className="data-table-wrap"><table className="data-table"><thead><tr><th scope="col">Target</th><th scope="col">Requested</th><th scope="col">Status</th>{!compact && <th scope="col">Findings</th>}<th scope="col"><span className="sr-only">Details</span></th></tr></thead><tbody>{scans.map((scan) => <tr key={scan.id}><td><a href={`/app/scans/${scan.id}`}>{scan.target_url}</a></td><td>{scan.created_at ? new Date(scan.created_at).toLocaleString() : "—"}</td><td><ScanStatus status={scan.status} /></td>{!compact && <td>{scan.finding_count}</td>}<td><a className="text-button" href={`/app/scans/${scan.id}`}>Open</a></td></tr>)}</tbody></table></div>;
}

function ScanHistoryPage({ initialStatus = "" }) {
  const [result, setResult] = useState(/** @type {ScanPage} */ ({ items: [], total: 0, limit: 10, offset: 0 }));
  const [searchText, setSearchText] = useState("");
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState(initialStatus);
  const [severity, setSeverity] = useState("");
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    setLoading(true);
    const params = new URLSearchParams({ limit: "10", offset: String(offset) });
    if (search) params.set("search", search);
    if (status) params.set("status", status);
    if (severity) params.set("severity", severity);
    apiRequest(`/api/scans?${params}`)
      .then(async (response) => {
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || "Unable to load scan history.");
        if (active) { setResult(data); setError(""); }
      })
      .catch((cause) => { if (active) setError(cause.message); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [offset, search, severity, status]);
  function applySearch(event) {
    event.preventDefault();
    setOffset(0);
    setSearch(searchText.trim());
  }
  const title = initialStatus === "active" ? "Scan in progress" : "Scan history";
  return <div className="content"><Breadcrumbs title={title} /><div className="page-heading"><div><p className="eyebrow">Account-owned assessments</p><h1>{title}</h1></div><a className="primary" href="/app/scans/new"><Icon name="plus" />New security scan</a></div><form className="scan-filters" onSubmit={applySearch}><label>Search targets<input value={searchText} onChange={(event) => setSearchText(event.target.value)} placeholder="example.com" /></label><label>Status<select value={status} onChange={(event) => { setOffset(0); setStatus(event.target.value); }}><option value="">All statuses</option><option value="active">Queued or running</option><option value="queued">Queued</option><option value="running">Running</option><option value="completed">Completed</option><option value="failed">Failed</option></select></label><label>Severity<select value={severity} onChange={(event) => { setOffset(0); setSeverity(event.target.value); }}><option value="">All severities</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="info">Informational</option></select></label><button className="secondary" type="submit">Search</button></form>{error ? <div className="form-error" role="alert">{error}</div> : loading ? <div className="panel skeleton-panel" role="status" aria-label="Loading scan history"><i /><i /><i /></div> : result.items.length ? <><div className="panel scan-table-panel"><ScanTable scans={result.items} /></div><div className="pagination"><span>Showing {result.offset + 1}–{Math.min(result.offset + result.items.length, result.total)} of {result.total}</span><div><button className="secondary" disabled={!offset} onClick={() => setOffset(Math.max(0, offset - 10))}>Previous</button><button className="secondary" disabled={offset + 10 >= result.total} onClick={() => setOffset(offset + 10)}>Next</button></div></div></> : <Placeholder icon="radar" title={search || status || severity ? "No matching scans" : "No scans yet"} body={search || status || severity ? "Try changing the search text or filters." : "Your account scan history will appear here after a permitted passive check."} action="Start a security check" href="/app/scans/new" />}</div>;
}

function NewScanPage() {
  const [targetUrl, setTargetUrl] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  async function submit(event) {
    event.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      const response = await csrfRequest("/api/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target_url: targetUrl, scan_type: "passive_http_headers", authorized }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Unable to start the passive check.");
      window.location.assign(`/app/scans/${data.id}`);
    } catch (cause) {
      setError(cause.message === "Failed to fetch" ? "The scan service is unavailable." : cause.message);
    } finally { setSubmitting(false); }
  }
  return <div className="content"><Breadcrumbs title="New security scan" /><div className="page-heading"><div><p className="eyebrow">Authorized, non-intrusive check</p><h1>New security scan</h1></div></div><div className="scan-layout"><form className="panel scan-form" onSubmit={submit}><label>Public website URL<input type="url" required maxLength="2048" placeholder="https://example.com" value={targetUrl} onChange={(event) => setTargetUrl(event.target.value)} aria-describedby="scan-url-help" /><small id="scan-url-help">Use a public hostname only. Credentials, query strings, fragments, IP literals, and non-standard ports are rejected.</small></label><label>Available scan type<select defaultValue="passive_http_headers"><option value="passive_http_headers">Passive HTTP response-header check</option></select><small>This sends a bounded HTTP HEAD request only. It does not retrieve page content, exploit vulnerabilities, or check reputation.</small></label><label className="authorization-check"><input type="checkbox" checked={authorized} onChange={(event) => setAuthorized(event.target.checked)} required /><span>I own this website or have explicit permission to assess it. I understand SecureScope relies on this attestation and does not independently verify domain ownership.</span></label>{error && <p className="form-error" role="alert">{error}</p>}<button className="primary" disabled={submitting || !authorized}>{submitting ? "Queueing check…" : "Start passive check"}<Icon name="arrow" /></button></form><aside className="panel scan-scope-card"><span className="feature-icon"><Icon name="shield" /></span><h2>What will be checked</h2><ul><li>Only the final HTTP response headers are inspected.</li><li>Redirects are limited to the same hostname and every destination is revalidated.</li><li>Private, reserved, and link-local network addresses are blocked.</li><li>No page body is downloaded. The response is not a penetration test.</li></ul><p>Missing security headers are informational configuration observations, not proof of compromise.</p></aside></div></div>;
}

function ScanDetailsPage({ scanId }) {
  const [scan, setScan] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [deleting, setDeleting] = useState(false);
  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const response = await apiRequest(`/api/scans/${scanId}`);
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || "Unable to load this scan.");
        if (active) { setScan(data); setError(""); }
      } catch (cause) { if (active) setError(cause.message); }
      finally { if (active) setLoading(false); }
    }
    load();
    const timer = window.setInterval(() => {
      if (!scan || ["queued", "running"].includes(scan.status)) load();
    }, 1400);
    return () => { active = false; window.clearInterval(timer); };
  }, [scanId, scan?.status]);
  async function removeScan() {
    if (!window.confirm("Delete this scan and its findings from your account history?")) return;
    setDeleting(true);
    setError("");
    try {
      const response = await csrfRequest(`/api/scans/${scanId}`, { method: "DELETE" });
      if (!response.ok) {
        const data = await response.json();
        throw new Error(data.detail || "Unable to delete this scan.");
      }
      window.location.assign("/app/scans");
    } catch (cause) { setError(cause.message); setDeleting(false); }
  }
  return <div className="content"><Breadcrumbs title="Scan details" /><div className="page-heading"><div><p className="eyebrow">Account-owned result</p><h1>Scan details</h1></div>{scan && !["queued", "running"].includes(scan.status) && <div className="report-actions"><a className="secondary" href={`${API}/api/scans/${scanId}/report?format=json`}>Download JSON</a><a className="secondary" href={`${API}/api/scans/${scanId}/report?format=pdf`}>Download PDF</a><button className="danger-button" onClick={removeScan} disabled={deleting}>{deleting ? "Deleting…" : "Delete scan"}</button></div>}</div>{error && <div className="form-error" role="alert">{error}</div>}{loading && !scan ? <div className="panel skeleton-panel" role="status" aria-label="Loading scan details"><i /><i /><i /></div> : !scan ? <Placeholder icon="radar" title="Scan unavailable" body={error || "This scan does not exist in your account."} action="Back to scan history" href="/app/scans" /> : <><article className="panel scan-overview"><div><span className="panel-tag">{scan.scan_type}</span><h2>{scan.target_url}</h2><p>Requested {new Date(scan.created_at).toLocaleString()} · {scan.provider}</p></div><ScanStatus status={scan.status} /></article>{["queued", "running"].includes(scan.status) && <div className="panel scan-progress-panel" role="status"><strong>{scan.status === "queued" ? "Scan queued" : "Passive check running"}</strong><p>Progress is indeterminate; SecureScope does not report fabricated percentages.</p><div className="indeterminate-progress" aria-hidden="true"><i /></div></div>}{scan.status === "failed" && <div className="form-error scan-failure" role="alert">{scan.failure_reason || "The passive check failed."}</div>}{scan.status === "completed" && <div className="scan-facts"><span>Final URL<strong>{scan.final_url}</strong></span><span>HTTP response<strong>{scan.http_status ?? "—"}</strong></span><span>Same-host redirects<strong>{scan.redirect_count}</strong></span><span>Recorded findings<strong>{scan.finding_count}</strong></span></div>}{scan.status === "completed" && <section className="panel findings-panel"><div className="panel-heading"><div><h3>Findings</h3><p>Configuration observations from the recorded response</p></div><span className="panel-tag">{scan.finding_count}</span></div>{scan.findings.length ? <div className="finding-list">{scan.findings.map((finding) => <article className="finding-card" key={finding.id}><div className="finding-heading"><h4><a href={`/app/findings/${finding.id}`}>{finding.title}</a></h4><span className={`severity-badge ${finding.severity}`}>{finding.severity}</span></div><p className="finding-evidence"><strong>Evidence:</strong> {finding.evidence}</p><p><strong>Recommended action:</strong> {finding.recommendation}</p><small>{finding.category.replaceAll("_", " ")} · {finding.source}</small></article>)}</div> : <div className="chart-empty"><strong>No header observations were recorded.</strong><span>This result does not guarantee that the website is safe.</span></div>}</section>}{scan.status === "completed" && <section className="panel limitations-panel"><h3>Limitations</h3><ul>{scan.limitations.map((limitation) => <li key={limitation}>{limitation}</li>)}</ul></section>}</>}</div>;
}

function FindingsPage() {
  const [severity, setSeverity] = useState("");
  const [result, setResult] = useState({ items: [], total: 0 });
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    let active = true;
    setLoading(true);
    const params = new URLSearchParams({ limit: "100", offset: "0" });
    if (severity) params.set("severity", severity);
    apiRequest(`/api/findings?${params}`)
      .then(async (response) => {
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || "Unable to load findings.");
        if (active) { setResult(data); setError(""); }
      })
      .catch((cause) => { if (active) setError(cause.message); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [severity]);
  return <div className="content"><Breadcrumbs title="Findings" /><div className="page-heading"><div><p className="eyebrow">Persisted assessment observations</p><h1>Findings</h1></div><label className="inline-filter">Severity<select value={severity} onChange={(event) => setSeverity(event.target.value)}><option value="">All severities</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="info">Informational</option></select></label></div>{error ? <div className="form-error" role="alert">{error}</div> : loading ? <div className="panel skeleton-panel" role="status" aria-label="Loading findings"><i /><i /><i /></div> : result.items.length ? <div className="panel scan-table-panel"><div className="data-table-wrap"><table className="data-table"><thead><tr><th scope="col">Finding</th><th scope="col">Severity</th><th scope="col">Target</th><th scope="col">Source</th></tr></thead><tbody>{result.items.map((finding) => <tr key={finding.id}><td><a href={`/app/findings/${finding.id}`}>{finding.title}</a></td><td><span className={`severity-badge ${finding.severity}`}>{finding.severity}</span></td><td>{finding.target_url}</td><td>{finding.source}</td></tr>)}</tbody></table></div></div> : <Placeholder icon="bug" title="No findings recorded" body="Findings appear after a permitted passive response-header check. An empty list does not guarantee a website is safe." action="Start a security check" href="/app/scans/new" />}</div>;
}

function FindingDetailsPage({ findingId }) {
  const [finding, setFinding] = useState(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    apiRequest(`/api/findings/${findingId}`)
      .then(async (response) => {
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || "Finding not found.");
        if (active) setFinding(data);
      })
      .catch((cause) => { if (active) setError(cause.message); });
    return () => { active = false; };
  }, [findingId]);
  return <div className="content"><Breadcrumbs title="Finding details" /><div className="page-heading"><div><p className="eyebrow">Recorded evidence</p><h1>Finding details</h1></div></div>{error ? <Placeholder icon="bug" title="Finding unavailable" body={error} action="Back to findings" href="/app/findings" /> : !finding ? <div className="panel skeleton-panel" role="status" aria-label="Loading finding"><i /><i /></div> : <article className="panel finding-detail"><div className="finding-heading"><h2>{finding.title}</h2><span className={`severity-badge ${finding.severity}`}>{finding.severity}</span></div><p>Target: <a href={`/app/scans/${finding.scan_id}`}>{finding.target_url}</a></p><p>Category: {finding.category.replaceAll("_", " ")}</p><p>Recorded {new Date(finding.created_at).toLocaleString()}</p><h3>Evidence</h3><p>{finding.evidence}</p><h3>Recommended action</h3><p>{finding.recommendation}</p><small>Source: {finding.source}. This configuration observation is not proof of compromise.</small><a className="secondary" href={`/app/scans/${finding.scan_id}`}>View scan report</a></article>}</div>;
}

function ReportsPage() {
  const [scans, setScans] = useState([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    let active = true;
    apiRequest("/api/scans?limit=100&offset=0")
      .then(async (response) => {
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || "Unable to load reports.");
        if (active) setScans(data.items.filter((scan) => ["completed", "failed"].includes(scan.status)));
      })
      .catch((cause) => { if (active) setError(cause.message); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, []);
  return <div className="content"><Breadcrumbs title="Reports" /><div className="page-heading"><div><p className="eyebrow">Account-owned downloads</p><h1>Reports</h1></div></div><p className="page-intro">JSON and PDF exports are generated from each persisted scan record and its actual observations.</p>{error ? <div className="form-error" role="alert">{error}</div> : loading ? <div className="panel skeleton-panel" role="status" aria-label="Loading reports"><i /><i /></div> : scans.length ? <div className="panel scan-table-panel"><div className="data-table-wrap"><table className="data-table"><thead><tr><th scope="col">Target</th><th scope="col">Requested</th><th scope="col">Status</th><th scope="col">Downloads</th></tr></thead><tbody>{scans.map((scan) => <tr key={scan.id}><td><a href={`/app/scans/${scan.id}`}>{scan.target_url}</a></td><td>{new Date(scan.created_at).toLocaleString()}</td><td><ScanStatus status={scan.status} /></td><td className="table-actions"><a href={`${API}/api/scans/${scan.id}/report?format=json`}>JSON</a><a href={`${API}/api/scans/${scan.id}/report?format=pdf`}>PDF</a></td></tr>)}</tbody></table></div></div> : <Placeholder icon="file" title="No reports available" body="Reports can be downloaded after a passive check has completed or failed. No sample reports are presented as real findings." action="Start a security check" href="/app/scans/new" />}</div>;
}

function ScoreRing({ score }) {
  const circumference = 2 * Math.PI * 42;
  const offset = circumference - ((score || 0) / 100) * circumference;
  return <div className="score-ring" style={{ width: 96, height: 96 }}><svg viewBox="0 0 100 100" role="img" aria-label={score == null ? "Security score not assessed" : `Security score ${score}`}><circle className="ring-track" cx="50" cy="50" r="42" /><circle className="ring-value" cx="50" cy="50" r="42" strokeDasharray={circumference} strokeDashoffset={offset} /></svg><strong>{score == null ? "—" : score}</strong></div>;
}

function Metric({ icon, label, value, note }) {
  return <article className="metric-card"><div className={`metric-icon ${icon === "bug" ? "amber" : icon === "clock" ? "blue" : "mint"}`}><Icon name={icon} /></div><p>{label}</p><strong>{value}</strong><small>{note}</small></article>;
}

function Sidebar({ path, user, onLogout, logoutError, open, setOpen, sidebarRef }) {
  const admin = user?.role === "admin";
  const activeFor = (href) => href === "/admin" ? path === href : path === href || (href !== "/app" && path.startsWith(`${href}/`));
  const item = ([href, label, icon]) => <a key={href} className={activeFor(href) ? "active" : ""} href={href} aria-current={activeFor(href) ? "page" : undefined} onClick={() => setOpen(false)}><Icon name={icon} /><span>{label}</span></a>;
  return <>{open && <button type="button" className="sidebar-backdrop" aria-label="Close navigation" onClick={() => setOpen(false)} />}<aside ref={sidebarRef} id="app-navigation" className={`sidebar ${open ? "open" : ""}`}><Logo /><nav aria-label="Application navigation">{APP_PATHS.map(item)}<div className="nav-divider" /><span className="nav-group-label">ACCOUNT</span>{ACCOUNT_PATHS.map(item)}{admin && <><div className="nav-divider" /><span className="nav-group-label">ADMINISTRATION</span>{ADMIN_PATHS.map(item)}</>}</nav>{logoutError && <p className="sidebar-error" role="alert">{logoutError}</p>}<div className="sidebar-user"><div className="avatar" aria-hidden="true">{user.name.split(" ").map((n) => n[0]).join("").slice(0, 2).toUpperCase()}</div><div><strong>{user.name}</strong><small>{user.email}</small></div><button type="button" className="icon-button" onClick={onLogout} aria-label="Sign out"><Icon name="logout" size={17} /></button></div></aside></>;
}

function Header({ title, setOpen, menuButtonRef, navOpen }) {
  return <header className="topbar"><button ref={menuButtonRef} type="button" className="menu-button" onClick={() => setOpen(true)} aria-label="Open navigation" aria-controls="app-navigation" aria-expanded={navOpen}>☰</button><div className="app-breadcrumbs"><a href="/app">Workspace</a><Icon name="chevron" size={14} /><h2>{title}</h2></div><div className="top-actions"><a className="icon-button notification" href="/app/notifications" aria-label="Notification preferences"><Icon name="bell" /></a></div></header>;
}

const TITLES = {
  "/app": "Overview", "/app/scans": "Scan history", "/app/scans/history": "Scan history", "/app/scans/new": "New security scan", "/app/scans/in-progress": "Scan in progress", "/app/findings": "Findings", "/app/reports": "Reports", "/app/profile": "Profile", "/app/account-security": "Account security", "/app/notifications": "Notifications", "/app/settings": "Application settings", "/app/help": "Help & documentation", "/admin": "Admin overview", "/admin/users": "User management", "/admin/health": "System health", "/admin/audit": "Audit log", "/admin/contact": "Contact inbox",
};

function ContentPage({ path, user, onUserUpdated }) {
  if (path === "/app") return <Dashboard user={user} />;
  if (path === "/app/scans" || path === "/app/scans/history") return <ScanHistoryPage />;
  if (path === "/app/scans/in-progress") return <ScanHistoryPage initialStatus="active" />;
  if (path === "/app/scans/new") return <NewScanPage />;
  const scanMatch = path.match(/^\/app\/scans\/(\d+)$/);
  if (scanMatch) return <ScanDetailsPage scanId={scanMatch[1]} />;
  if (path === "/app/findings") return <FindingsPage />;
  const findingMatch = path.match(/^\/app\/findings\/(\d+)$/);
  if (findingMatch) return <FindingDetailsPage findingId={findingMatch[1]} />;
  if (path === "/app/reports") return <ReportsPage />;
  if (path === "/app/profile") return <ProfilePage user={user} onUserUpdated={onUserUpdated} />;
  if (path === "/app/account-security") return <AccountSecurityPage user={user} />;
  if (path === "/app/notifications") return <PreferencePage title="Notification preferences" description="Saved locally as notification preferences. Notification delivery is not configured in this deployment, so these settings do not send alerts." storageKey="securescope-notifications" options={["Assessment completion notices", "Important account updates", "Product announcements"]} />;
  if (path === "/app/settings") return <PreferencePage title="Application settings" description="Choose display preferences for this browser. Your selection is saved on this device." storageKey="securescope-settings" options={["Compact data tables", "Reduce decorative animation"]} />;
  if (path === "/app/help") return <HelpPage />;
  if (path.startsWith("/admin")) return <AdminPage path={path} user={user} />;
  return <div className="content"><Placeholder icon="help" title="Page not found" body="That workspace page does not exist." action="Return to overview" href="/app" /></div>;
}

function Breadcrumbs({ title }) {
  return <nav className="breadcrumbs" aria-label="Breadcrumb"><a href="/app">Workspace</a><Icon name="chevron" size={14} /><span aria-current="page">{title}</span></nav>;
}

function ProfilePage({ user, onUserUpdated }) {
  const [name, setName] = useState(user.name);
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  async function submit(event) {
    event.preventDefault(); setSaving(true); setStatus(""); setError("");
    try {
      const response = await csrfRequest("/api/auth/me", { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name }) });
      const data = await response.json(); if (!response.ok) throw new Error(data.detail || "Unable to update profile.");
      onUserUpdated(data); setStatus("Profile updated.");
    } catch (cause) { setError(cause.message === "Failed to fetch" ? "The account service is unavailable." : cause.message); }
    finally { setSaving(false); }
  }
  return <div className="content"><Breadcrumbs title="Profile" /><div className="page-heading"><div><p className="eyebrow">Your account</p><h1>Profile</h1></div></div><form className="panel settings-form" onSubmit={submit}><label>Full name<input value={name} onChange={(e) => setName(e.target.value)} required minLength="2" maxLength="120" /></label><label>Email address<input value={user.email} disabled /></label>{error && <p className="form-error" role="alert">{error}</p>}{status && <p className="inline-status" role="status">{status}</p>}<button className="primary" disabled={saving}>{saving ? "Saving…" : "Save profile"}</button></form></div>;
}

function AccountSecurityPage({ user }) {
  const [form, setForm] = useState({ current_password: "", new_password: "", confirm_password: "" });
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  async function submit(event) {
    event.preventDefault();
    setError("");
    setStatus("");
    if (form.new_password !== form.confirm_password) {
      setError("New passwords do not match.");
      return;
    }
    setSaving(true);
    try {
      const response = await csrfRequest("/api/auth/password/change", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ current_password: form.current_password, new_password: form.new_password }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Unable to change password.");
      setForm({ current_password: "", new_password: "", confirm_password: "" });
      setStatus("Password changed. Your other sessions have been signed out.");
    } catch (cause) {
      setError(cause.message === "Failed to fetch" ? "The account service is unavailable." : cause.message);
    } finally { setSaving(false); }
  }
  return <div className="content"><Breadcrumbs title="Account security" /><div className="page-heading"><div><p className="eyebrow">Protect your account</p><h1>Account security</h1></div></div>{!user.email_verified && <VerificationResend user={user} />}<form className="panel settings-form password-form" onSubmit={submit}><h2>Change password</h2><label>Current password<input type="password" autoComplete="current-password" value={form.current_password} onChange={(e) => setForm({ ...form, current_password: e.target.value })} required /></label><label>New password<input type="password" autoComplete="new-password" minLength="8" maxLength="128" value={form.new_password} onChange={(e) => setForm({ ...form, new_password: e.target.value })} required /></label><label>Confirm new password<input type="password" autoComplete="new-password" minLength="8" maxLength="128" value={form.confirm_password} onChange={(e) => setForm({ ...form, confirm_password: e.target.value })} required /></label>{error && <p className="form-error" role="alert">{error}</p>}{status && <p className="inline-status" role="status">{status}</p>}<button className="primary" disabled={saving}>{saving ? "Updating…" : "Change password"}</button></form><div className="security-info panel"><span className="feature-icon"><Icon name="shield" /></span><div><strong>Session protection</strong><p>Your session is held in an HttpOnly cookie. Signing out clears this browser’s session.</p><a href="/app">Return to your workspace</a></div></div></div>;
}

function VerificationResend({ user }) {
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function resend() {
    setBusy(true);
    setStatus("");
    setError("");
    try {
      const response = await csrfRequest("/api/auth/verification/resend", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: user.email }) });
      const data = await response.json();
      if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Unable to send a verification code.");
      setStatus(data.message);
    } catch (cause) { setError(cause.message === "Failed to fetch" ? "The account service is unavailable." : cause.message); }
    finally { setBusy(false); }
  }
  return <div className="security-info panel"><span className="feature-icon"><Icon name="mail" /></span><div><strong>Email verification required</strong><p>Verify your email address to use your account.</p><button className="secondary" type="button" onClick={resend} disabled={busy}>{busy ? "Sending…" : "Resend verification code"}</button>{error && <p className="form-error" role="alert">{error}</p>}{status && <p role="status">{status}</p>}</div></div>;
}

function PreferencePage({ title, description, storageKey, options }) {
  const [values, setValues] = useState(() => {
    try {
      const saved = JSON.parse(localStorage.getItem(storageKey) || "{}");
      return saved && typeof saved === "object" && !Array.isArray(saved) ? saved : {};
    } catch { return {}; }
  });
  function toggle(option) {
    const updated = { ...values, [option]: !values[option] };
    setValues(updated);
    localStorage.setItem(storageKey, JSON.stringify(updated));
    if (storageKey === "securescope-settings") applySettings(updated);
  }
  return <div className="content"><Breadcrumbs title={title} /><div className="page-heading"><div><p className="eyebrow">Workspace</p><h1>{title}</h1></div></div><div className="panel preferences"><p>{description}</p>{options.map((option) => <label className="preference-row" key={option}><span>{option}</span><input type="checkbox" checked={Boolean(values[option])} onChange={() => toggle(option)} /></label>)}<small>Preference changes save automatically.</small></div></div>;
}

function applySettings(values) {
  document.documentElement.classList.toggle("user-reduced-motion", Boolean(values["Reduce decorative animation"]));
  document.documentElement.classList.toggle("compact-tables", Boolean(values["Compact data tables"]));
}

function HelpPage() {
  return <div className="content"><Breadcrumbs title="Help & documentation" /><div className="page-heading"><div><p className="eyebrow">Guidance</p><h1>Help & documentation</h1></div></div><div className="help-grid"><FeatureCard icon="shield" title="Authorize your scope" body="Attest that you own or have explicit permission to assess the public hostname. SecureScope does not verify ownership independently." headingLevel={2} /><FeatureCard icon="radar" title="What the passive check does" body="It sends HTTP HEAD requests, follows same-host redirects only, and records response-header observations. It does not retrieve page content or run intrusive tests." headingLevel={2} /><FeatureCard icon="help" title="Contact the team" body="Send feedback or ask a product question using the contact form." headingLevel={2} /><a className="primary help-link" href="/contact">Contact SecureScope<Icon name="arrow" /></a></div></div>;
}

function AdminPage({ path, user }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  useEffect(() => {
    if (user?.role !== "admin") return;
    const endpoint = path === "/admin/users" ? "/api/admin/users" : path === "/admin/health" ? "/api/admin/health" : path === "/admin/audit" ? "/api/admin/audit" : path === "/admin/contact" ? "/api/admin/contact" : "/api/admin/summary";
    apiRequest(endpoint)
      .then(async (response) => { const body = await response.json(); if (!response.ok) throw new Error(body.detail || "Unable to load admin data."); return body; })
      .then(setData).catch((cause) => setError(cause.message === "Failed to fetch" ? "Admin service is unavailable." : cause.message));
  }, [path, user]);
  if (user?.role !== "admin") return <div className="content"><Breadcrumbs title="Admin area" /><Placeholder icon="lock" title="Administrator access required" body="This area is restricted to authorized administrators. No administrative data is available to this account." action="Return to overview" href="/app" /></div>;
  const title = TITLES[path] || "Admin overview";
  return <div className="content"><Breadcrumbs title={title} /><div className="page-heading"><div><p className="eyebrow">Restricted administration</p><h1>{title}</h1></div></div>{error ? <div className="form-error" role="alert">{error}</div> : !data ? <div className="panel skeleton-panel" role="status" aria-label="Loading administrator data"><i /><i /><i /></div> : <AdminData path={path} data={data} />}</div>;
}

function AdminData({ path, data }) {
  if (path === "/admin/users") return <DataPanel title="Registered users" rows={data.users || []} headers={["Name", "Email", "Role", "Created"]} keys={["name", "email", "role", "created_at"]} />;
  if (path === "/admin/audit") return <DataPanel title="Recent audit events" rows={data.events || []} headers={["Event", "Actor", "Details", "Time"]} keys={["action", "actor", "details", "created_at"]} />;
  if (path === "/admin/contact") return <DataPanel title="Contact messages" rows={data.messages || []} headers={["Name", "Email", "Message", "Received"]} keys={["name", "email", "message", "created_at"]} />;
  if (path === "/admin/health") return <div className="admin-metrics"><Metric icon="check" label="API status" value={data.api || "—"} note="Current service" /><Metric icon="chart" label="Database" value={data.database || "—"} note="Connection check" /></div>;
  return <div className="admin-metrics"><Metric icon="users" label="Registered users" value={String(data.user_count ?? "—")} note="All account records" /><Metric icon="file" label="Audit events" value={String(data.audit_event_count ?? "—")} note="Recorded account events" /><Metric icon="chart" label="API status" value={data.api || "—"} note="Current service" /></div>;
}

function DataPanel({ title, rows, headers, keys }) {
  return <article className="panel admin-table-panel"><div className="panel-heading"><h2 id="admin-table-title">{title}</h2><span className="panel-tag">{rows.length} records</span></div>{rows.length ? <div className="admin-table data-table-wrap"><table className="data-table" aria-labelledby="admin-table-title"><thead><tr>{headers.map((header) => <th key={header} scope="col">{header}</th>)}</tr></thead><tbody>{rows.map((row, index) => <tr key={row.id || index}>{keys.map((key) => <td key={key}>{row[key] ?? "—"}</td>)}</tr>)}</tbody></table></div> : <p className="admin-empty">No records to display.</p>}</article>;
}

function Application({ path, user, logoutError, onUserUpdated, onLogout }) {
  const [navOpen, setNavOpen] = useState(false);
  const menuButtonRef = useRef(null);
  const sidebarRef = useRef(null);
  const title = TITLES[path] || (path.startsWith("/admin") ? "Administrator area" : "Workspace");
  useEffect(() => {
    if (!navOpen) return undefined;
    function closeOnEscape(event) {
      if (event.key === "Escape") {
        setNavOpen(false);
        menuButtonRef.current?.focus();
      }
    }
    document.addEventListener("keydown", closeOnEscape);
    return () => document.removeEventListener("keydown", closeOnEscape);
  }, [navOpen]);
  function closeNavigation() {
    setNavOpen(false);
    menuButtonRef.current?.focus();
  }
  function openNavigation() {
    setNavOpen(true);
    window.requestAnimationFrame(() => sidebarRef.current?.querySelector("nav a")?.focus());
  }
  return <main className="app-shell"><Sidebar path={path} user={user} onLogout={onLogout} logoutError={logoutError} open={navOpen} setOpen={closeNavigation} sidebarRef={sidebarRef} /><section className="workspace"><Header title={title} setOpen={openNavigation} menuButtonRef={menuButtonRef} navOpen={navOpen} /><div className="route-transition" key={path}><ContentPage path={path} user={user} onUserUpdated={onUserUpdated} /></div></section></main>;
}

function LoadingScreen() {
  return <main className="loading-screen"><Logo /><div className="loading-line" /><span className="sr-only">Checking your session…</span></main>;
}

export default function App() {
  const path = window.location.pathname.replace(/\/+$/, "") || "/";
  const [user, setUser] = useState(null);
  const [logoutError, setLogoutError] = useState("");
  const [checking, setChecking] = useState(path.startsWith("/app") || path.startsWith("/admin"));
  const protectedPath = path.startsWith("/app") || path.startsWith("/admin");
  useEffect(() => {
    try {
      const saved = JSON.parse(localStorage.getItem("securescope-settings") || "{}");
      applySettings(saved && typeof saved === "object" && !Array.isArray(saved) ? saved : {});
    }
    catch { applySettings({}); }
  }, []);
  useEffect(() => {
    if (!protectedPath) return;
    apiRequest("/api/auth/me")
      .then((response) => response.ok ? response.json() : Promise.reject(new Error("Session expired")))
      .then(setUser)
      .catch(() => setUser(null))
      .finally(() => setChecking(false));
  }, [protectedPath]);
  useEffect(() => {
    if (protectedPath && !checking && !user) {
      const returnPath = `${path}${window.location.search}`;
      window.location.replace(`/login?next=${encodeURIComponent(returnPath)}`);
    }
  }, [checking, path, protectedPath, user]);
  const publicPage = useMemo(() => {
    if (path === "/") return <LandingPage />;
    if (path === "/login" || path === "/register") return <AuthScreen mode={path === "/login" ? "login" : "register"} onAuth={setUser} />;
    if (path === "/forgot-password") return <RecoveryPage />;
    if (path === "/reset-password") return <RecoveryPage reset />;
    if (path === "/verify-email") return <EmailVerificationPage />;
    if (path === "/terms") return <LegalPage type="terms" />;
    if (path === "/privacy") return <LegalPage type="privacy" />;
    if (path === "/contact") return <ContactPage />;
    if (CONTENT[path]) return <MarketingContent path={path} />;
    return <div className="marketing-page"><MarketingNav /><main className="recovery-content"><span className="eyebrow">404</span><h1>Page not found.</h1><p>That SecureScope page does not exist.</p><a className="primary" href="/">Back to home<Icon name="arrow" /></a></main><Footer /></div>;
  }, [path]);
  if (!protectedPath) return publicPage;
  if (checking || !user) return <LoadingScreen />;
  async function logout() {
    setLogoutError("");
    try {
      const response = await csrfRequest("/api/auth/logout", { method: "POST" });
      if (!response.ok) throw new Error("Unable to sign out securely. Please try again.");
      setUser(null);
      window.location.assign("/");
    } catch (cause) {
      setLogoutError(cause.message === "Failed to fetch" ? "The account service is unavailable. Please try again." : cause.message);
    }
  }
  return <Application path={path} user={user} logoutError={logoutError} onUserUpdated={setUser} onLogout={logout} />;
}
