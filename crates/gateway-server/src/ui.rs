//! Lightweight embedded local status & write-only credential configuration UI.
//!
//! ## Security & Modern Web Standards Invariants
//! - **Write-only credential UX (zero reveal even to account owner)**:
//!   - All secret inputs use `<input type="password" autocomplete="off" spellcheck="false">`.
//!   - NO show-password toggle, NO reveal endpoint, NO copy-secret button, NO prefill.
//!   - Inputs are wiped immediately on submit; status displays non-secret metadata only.
//! - **Strict CSP**:
//!   `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`
//!   - Zero inline scripts, zero inline styles, zero inline event handlers, zero `innerHTML`.
//! - **Modern Web Standards / WCAG 2.1 AA**:
//!   - Semantic landmarks (`<header>`, `<main>`, `<section>`, `<footer>`), native `<dialog>`,
//!     native form controls with `color-scheme: dark` and `accent-color`, CSS Container Queries
//!     (`container-type: inline-size` + `@container`), `scrollbar-gutter: stable`,
//!     `font-variant-numeric: tabular-nums lining-nums`, `:focus-visible`, `aria-live="polite"`,
//!     and `@media (prefers-reduced-motion: reduce)`.

pub const INDEX_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <title>QuantVibe Trade Gateway — Local Control &amp; Write-Only Vault</title>
  <link rel="stylesheet" href="/assets/app.css">
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand">
        <h1>QuantVibe Trade Gateway</h1>
        <p class="subtitle">Local pure-Rust broker plugin router &amp; write-only credential vault</p>
      </div>
      <div class="status-pills" aria-live="polite">
        <span id="health-badge" class="pill pill-neutral">Checking gateway...</span>
        <span id="kill-badge" class="pill pill-neutral">Kill switch: ...</span>
      </div>
    </div>
  </header>

  <main class="layout">
    <div id="live-banner" class="banner" role="status" aria-live="polite" hidden></div>

    <section class="panel" aria-labelledby="vault-heading">
      <div class="panel-header">
        <h2 id="vault-heading">Write-Only Broker Credentials</h2>
        <span class="pill pill-secure">Zero-Reveal Vault (0600 Encrypted)</span>
      </div>
      <p class="notice">
        API keys and tokens are encrypted at rest and can <strong>never</strong> be viewed,
        exported, or revealed again from this UI or API — not even by the account owner.
        To rotate a key, save a new value over the same profile.
      </p>

      <form id="cred-form" class="form-grid" autocomplete="off">
        <div class="field">
          <label for="cred-plugin">Broker Plugin</label>
          <select id="cred-plugin" name="plugin_id" required>
            <option value="alpaca">Alpaca Trading API v2</option>
            <option value="robinhood">Robinhood Brokerage Plugin</option>
          </select>
        </div>

        <div class="field">
          <label for="cred-env">Environment</label>
          <select id="cred-env" name="environment" required>
            <option value="paper">Paper (sandbox)</option>
            <option value="live">Live (requires dual live lock + env vault key)</option>
          </select>
        </div>

        <div class="field">
          <label for="cred-profile">Profile ID</label>
          <input
            id="cred-profile"
            name="profile_id"
            type="text"
            value="alpaca-paper"
            required
            pattern="[a-z0-9][a-z0-9_-]{1,47}"
            autocomplete="off"
            spellcheck="false"
          >
        </div>

        <div class="field" id="group-api-key">
          <label for="cred-api-key">API Key (Write-Only)</label>
          <input
            id="cred-api-key"
            name="api_key"
            type="password"
            placeholder="Enter key (never shown again after save)"
            autocomplete="new-password"
            spellcheck="false"
          >
        </div>

        <div class="field" id="group-api-secret">
          <label id="cred-api-secret-label" for="cred-api-secret">API Secret / Signing Key (Write-Only)</label>
          <input
            id="cred-api-secret"
            name="api_secret"
            type="password"
            placeholder="Enter secret (never shown again after save)"
            autocomplete="new-password"
            spellcheck="false"
          >
        </div>

        <div class="field" id="group-oauth-token" hidden>
          <label for="cred-access-token">OAuth Access Token (Write-Only)</label>
          <input
            id="cred-access-token"
            name="access_token"
            type="password"
            placeholder="Enter OAuth token (never shown again after save)"
            autocomplete="new-password"
            spellcheck="false"
          >
        </div>

        <div class="field">
          <label for="gateway-token">Gateway Auth Token (Optional, Session Memory Only)</label>
          <input
            id="gateway-token"
            name="gateway_token"
            type="password"
            placeholder="Required only if TRADE_GATEWAY_AUTH_TOKEN is set"
            autocomplete="off"
            spellcheck="false"
          >
        </div>

        <div class="form-actions">
          <button type="submit" class="btn btn-primary">Save Credentials (Write-Only)</button>
          <button type="button" id="refresh-btn" class="btn btn-secondary">Refresh Status</button>
        </div>
      </form>

      <div class="table-wrap">
        <table aria-label="Configured write-only credential profiles">
          <thead>
            <tr>
              <th scope="col">Profile</th>
              <th scope="col">Plugin</th>
              <th scope="col">Env</th>
              <th scope="col">Fields Present</th>
              <th scope="col">Revision</th>
              <th scope="col">Revealable</th>
              <th scope="col">Updated (UTC)</th>
            </tr>
          </thead>
          <tbody id="cred-status-body">
            <tr><td colspan="7" class="muted">No credential profiles saved yet.</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel" aria-labelledby="plugins-heading">
      <div class="panel-header">
        <h2 id="plugins-heading">Registered Broker Plugins</h2>
        <button type="button" id="open-kill-dialog" class="btn btn-danger">Emergency Kill Switch</button>
      </div>
      <div class="table-wrap">
        <table aria-label="Registered broker plugins">
          <thead>
            <tr>
              <th scope="col">Plugin ID</th>
              <th scope="col">Name</th>
              <th scope="col">Transport</th>
              <th scope="col">Env</th>
              <th scope="col">Protocol</th>
              <th scope="col">Capabilities</th>
            </tr>
          </thead>
          <tbody id="plugins-body">
            <tr><td colspan="6" class="muted">Loading plugins...</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel" aria-labelledby="prefs-heading">
      <div class="panel-header">
        <h2 id="prefs-heading">User Trading Preferences (Gateway-Enforced)</h2>
        <span class="pill pill-secure">Non-Bypassable Common Layer</span>
      </div>
      <form id="prefs-form" class="form-grid" autocomplete="off">
        <div class="field">
          <label for="pref-max-notional">Max Order Notional (USD)</label>
          <input id="pref-max-notional" type="text" value="25000" required class="num">
        </div>
        <div class="field">
          <label for="pref-max-pos-pct">Max Single Position Ratio (0..1)</label>
          <input id="pref-max-pos-pct" type="text" value="0.25" required class="num">
        </div>
        <div class="field">
          <label for="pref-max-daily-loss">Max Daily Loss (USD)</label>
          <input id="pref-max-daily-loss" type="text" value="2500" required class="num">
        </div>
        <div class="field">
          <label for="pref-max-drawdown">Max Drawdown Ratio (0..1)</label>
          <input id="pref-max-drawdown" type="text" value="0.15" required class="num">
        </div>
        <div class="field">
          <label for="pref-allowed-symbols">Allowed Symbols (comma-separated, BRK.B == BRK-B)</label>
          <input id="pref-allowed-symbols" type="text" placeholder="Leave empty to allow all">
        </div>
        <div class="field">
          <label for="pref-blocked-symbols">Blocked Symbols (comma-separated, BRK.B == BRK-B)</label>
          <input id="pref-blocked-symbols" type="text" placeholder="Optional denylist">
        </div>
        <div class="field">
          <label for="pref-max-orders-day">Max Orders Per Day</label>
          <input id="pref-max-orders-day" type="number" min="0" step="1" value="100" required class="num">
        </div>
        <div class="field">
          <label for="pref-approval-threshold">Stage B Approval Threshold USD (optional)</label>
          <input id="pref-approval-threshold" type="text" placeholder="e.g. 5000" class="num">
        </div>
        <div class="field">
          <label for="pref-target-invested-cap">Investment Cap (USD) — optional, permanent</label>
          <input id="pref-target-invested-cap" type="number" inputmode="decimal" min="0" step="0.01" placeholder="Uncapped" class="num">
        </div>
        <div class="field">
          <label for="pref-wash-sale-policy">Wash-Sale Guideline (30-Day IRS, Advisory)</label>
          <select id="pref-wash-sale-policy">
            <option value="info">Info only — UI tracking, hidden from AI</option>
            <option value="warn">Advisory warning — shown to AI (Default)</option>
            <option value="off">Off — disable 30-day tracking</option>
          </select>
        </div>
        <div class="checkbox-row">
          <input id="pref-require-bracket" type="checkbox" checked>
          <label for="pref-require-bracket">Require broker-native GTC bracket (TP + SL) on opening equity entries</label>
        </div>
        <div class="checkbox-row">
          <input id="pref-require-approval" type="checkbox">
          <label for="pref-require-approval">Require Stage B operator approval for all opening orders</label>
        </div>
        <div class="checkbox-row">
          <input id="pref-allow-equities" type="checkbox" checked>
          <label for="pref-allow-equities">Allow US equity orders</label>
        </div>
        <div class="checkbox-row">
          <input id="pref-allow-options" type="checkbox" checked>
          <label for="pref-allow-options">Allow options orders</label>
        </div>
        <div class="checkbox-row">
          <input id="pref-allow-short" type="checkbox">
          <label for="pref-allow-short">Allow equity short selling</label>
        </div>
        <div class="checkbox-row">
          <input id="pref-allow-extended" type="checkbox" checked>
          <label for="pref-allow-extended">Allow extended-hours LIMIT+DAY orders</label>
        </div>
        <div class="form-actions">
          <button type="submit" class="btn btn-primary">Save Trading Preferences</button>
        </div>
      </form>
    </section>

    <section class="panel" aria-labelledby="wash-sales-heading">
      <div class="panel-header">
        <h2 id="wash-sales-heading">Wash-Sale Tax Impact (IRC &sect;1091, Informational)</h2>
        <span id="ws-policy-pill" class="pill">--</span>
      </div>
      <div class="form-grid">
        <div class="field">
          <label for="ws-tax-rate">Est. Marginal Tax Rate (%)</label>
          <input id="ws-tax-rate" type="number" inputmode="decimal" min="0" max="60" step="0.5" value="24" class="num">
        </div>
      </div>
      <p id="ws-impact-summary" class="muted num" aria-live="polite">Loading wash-sale telemetry...</p>
      <p class="muted">Estimated from the latest 500 broker fills using FIFO &plusmn;30-day matching. IRC &sect;1091 defers disallowed losses into replacement cost basis rather than blocking trades. Not tax advice.</p>
      <div class="table-wrap">
        <table aria-label="Triggered IRC Section 1091 wash-sale events">
          <thead>
            <tr>
              <th scope="col">Loss Date</th>
              <th scope="col">Loss Symbol</th>
              <th scope="col">Replacement</th>
              <th scope="col">Rebuy (Days)</th>
              <th scope="col" class="num">Qty (sh-eq)</th>
              <th scope="col" class="num">Disallowed Loss</th>
              <th scope="col" class="num">Est. Tax Deferred</th>
              <th scope="col">Status</th>
            </tr>
          </thead>
          <tbody id="ws-events-body">
            <tr><td colspan="8" class="muted">No triggered wash sales detected.</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel" aria-labelledby="approvals-heading">
      <div class="panel-header">
        <h2 id="approvals-heading">Stage B Pending Approvals</h2>
      </div>
      <div class="table-wrap">
        <table aria-label="Stage B pending order approvals">
          <thead>
            <tr>
              <th scope="col">Approval ID</th>
              <th scope="col">Symbol</th>
              <th scope="col">Notional</th>
              <th scope="col">Status</th>
              <th scope="col">Reason</th>
              <th scope="col">Action</th>
            </tr>
          </thead>
          <tbody id="approvals-body">
            <tr><td colspan="6" class="muted">No pending approvals.</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel" aria-labelledby="alerts-heading">
      <div class="panel-header">
        <h2 id="alerts-heading">Trade &amp; Guardrail Alerts (Redacted Audit Feed)</h2>
        <span class="pill pill-secure">Write-Only Alert Destinations</span>
      </div>
      <form id="alert-dest-form" class="form-grid" autocomplete="off">
        <div class="field">
          <label for="alert-dest-id">Alert Destination ID</label>
          <input
            id="alert-dest-id"
            type="text"
            placeholder="e.g. primary-webhook"
            required
            pattern="[a-z0-9][a-z0-9_-]{1,47}"
            autocomplete="off"
            spellcheck="false"
          >
        </div>
        <div class="field">
          <label for="alert-dest-kind">Transport Kind</label>
          <select id="alert-dest-kind" required>
            <option value="webhook_json">HTTPS Webhook (JSON)</option>
            <option value="notifyhub_protobuf">NotifyHub (Binary Protobuf)</option>
          </select>
        </div>
        <div class="field">
          <label for="alert-dest-url">Destination Endpoint URL (Write-Only HTTPS)</label>
          <input
            id="alert-dest-url"
            type="password"
            placeholder="https://... (never shown again after save)"
            required
            autocomplete="new-password"
            spellcheck="false"
          >
        </div>
        <div class="field">
          <label for="alert-dest-bearer">Optional Bearer Token (Write-Only)</label>
          <input
            id="alert-dest-bearer"
            type="password"
            placeholder="Optional auth token (never shown again)"
            autocomplete="new-password"
            spellcheck="false"
          >
        </div>
        <div class="form-actions">
          <button type="submit" class="btn btn-primary">Save Alert Destination (Write-Only)</button>
        </div>
      </form>
      <div class="table-wrap table-wrap-spaced">
        <table aria-label="Configured write-only alert destinations">
          <thead>
            <tr>
              <th scope="col">Destination ID</th>
              <th scope="col">Kind</th>
              <th scope="col">Enabled</th>
              <th scope="col">Revealable</th>
              <th scope="col">Updated (UTC)</th>
            </tr>
          </thead>
          <tbody id="alert-dests-body">
            <tr><td colspan="5" class="muted">No alert destinations configured yet.</td></tr>
          </tbody>
        </table>
      </div>
      <div class="table-wrap">
        <table aria-label="Recent trade and guardrail alerts">
          <thead>
            <tr>
              <th scope="col">Time (UTC)</th>
              <th scope="col">Kind</th>
              <th scope="col">Symbol</th>
              <th scope="col">Detail</th>
            </tr>
          </thead>
          <tbody id="alerts-body">
            <tr><td colspan="4" class="muted">No alerts recorded yet.</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel" aria-labelledby="account-heading">
      <div class="panel-header">
        <h2 id="account-heading">Active Account Snapshot</h2>
      </div>
      <dl id="account-metrics" class="metrics-grid">
        <div class="metric"><dt>Account</dt><dd id="m-acct">--</dd></div>
        <div class="metric"><dt>Equity</dt><dd id="m-equity" class="num">--</dd></div>
        <div class="metric"><dt>Cash</dt><dd id="m-cash" class="num">--</dd></div>
        <div class="metric"><dt>Buying Power</dt><dd id="m-bp" class="num">--</dd></div>
      </dl>
    </section>
  </main>

  <dialog id="kill-dialog" aria-labelledby="kill-dialog-title">
    <form id="kill-form" method="dialog" class="dialog-body">
      <h2 id="kill-dialog-title">Emergency Kill Switch</h2>
      <p class="notice">Arming the kill switch immediately rejects new opening orders across all plugins.</p>
      <div class="field">
        <label for="kill-reason">Reason</label>
        <input id="kill-reason" type="text" placeholder="Operator halt reason" autocomplete="off">
      </div>
      <div class="checkbox-row">
        <input id="kill-allow-closes" type="checkbox" checked>
        <label for="kill-allow-closes">Permit strictly risk-reducing closing orders while armed</label>
      </div>
      <div class="form-actions">
        <button type="button" id="arm-kill-btn" class="btn btn-danger">Arm Kill Switch</button>
        <button type="button" id="disarm-kill-btn" class="btn btn-secondary">Disarm</button>
        <button type="submit" class="btn btn-secondary">Close</button>
      </div>
    </form>
  </dialog>

  <footer class="footer">
    <p>QuantVibe Trade Gateway (Apache-2.0) — Loopback-first execution boundary with write-only secret isolation.</p>
  </footer>

  <script src="/assets/app.js" defer></script>
</body>
</html>
"#;

pub const APP_CSS: &str = r#"/* Modern Web Standards stylesheet for QuantVibe Trade Gateway Local Control UI */
:root {
  color-scheme: dark;
  accent-color: #38bdf8;
  --bg: #0b1120;
  --surface: #111827;
  --surface-alt: #1e293b;
  --border: #334155;
  --text: #f1f5f9;
  --muted: #94a3b8;
  --accent: #38bdf8;
  --accent-strong: #0284c7;
  --ok: #22c55e;
  --danger: #ef4444;
  --radius: 10px;
}

*,
*::before,
*::after {
  box-sizing: border-box;
}

html,
body {
  margin: 0;
  padding: 0;
  background: var(--bg);
  color: var(--text);
  font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  line-height: 1.5;
  overflow-x: clip;
}

.topbar {
  border-bottom: 1px solid var(--border);
  background: var(--surface);
}

.topbar-inner {
  max-width: 1120px;
  margin: 0 auto;
  padding: 1rem 1.25rem;
  display: flex;
  flex-wrap: wrap;
  gap: 0.75rem 1.5rem;
  align-items: center;
  justify-content: space-between;
}

.brand h1 {
  margin: 0;
  font-size: 1.25rem;
  font-weight: 700;
}

.subtitle {
  margin: 0.15rem 0 0;
  font-size: 0.875rem;
  color: var(--muted);
}

.status-pills {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
}

.pill {
  display: inline-flex;
  align-items: center;
  padding: 0.25rem 0.65rem;
  border-radius: 999px;
  font-size: 0.8rem;
  font-weight: 600;
  border: 1px solid var(--border);
  background: var(--surface-alt);
}

.pill-ok {
  border-color: #166534;
  background: #052e16;
  color: #86efac;
}

.pill-danger {
  border-color: #991b1b;
  background: #450a0a;
  color: #fca5a5;
}

.pill-secure {
  border-color: #075985;
  background: #082f49;
  color: #7dd3fc;
}

.layout {
  max-width: 1120px;
  margin: 1.25rem auto;
  padding: 0 1.25rem;
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 1.25rem;
}

.panel {
  container-type: inline-size;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 1.25rem;
}

.panel-header {
  display: flex;
  flex-wrap: wrap;
  gap: 0.75rem;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 0.75rem;
}

.panel-header h2 {
  margin: 0;
  font-size: 1.05rem;
}

.notice {
  margin: 0 0 1rem;
  padding: 0.75rem 0.9rem;
  border-radius: 8px;
  background: #0f172a;
  border: 1px solid var(--border);
  color: #cbd5e1;
  font-size: 0.875rem;
}

.banner {
  padding: 0.75rem 1rem;
  border-radius: 8px;
  border: 1px solid #075985;
  background: #082f49;
  color: #e0f2fe;
  font-size: 0.9rem;
}

.banner.error {
  border-color: #991b1b;
  background: #450a0a;
  color: #fecaca;
}

.form-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0.85rem 1rem;
  margin-bottom: 1rem;
}

@container (max-width: 640px) {
  .form-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}

.field {
  display: flex;
  flex-direction: column;
  gap: 0.35rem;
}

.field label {
  font-size: 0.825rem;
  font-weight: 600;
  color: #cbd5e1;
}

.field input,
.field select {
  width: 100%;
  min-height: 2.4rem;
  padding: 0.5rem 0.7rem;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: #0f172a;
  color: var(--text);
  font-size: 0.9rem;
}

.checkbox-row {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  margin: 0.75rem 0;
}

.form-actions {
  grid-column: 1 / -1;
  display: flex;
  flex-wrap: wrap;
  gap: 0.6rem;
}

.btn {
  min-height: 2.4rem;
  padding: 0.5rem 0.95rem;
  border-radius: 6px;
  border: 1px solid var(--border);
  font-weight: 600;
  font-size: 0.875rem;
  cursor: pointer;
  color: var(--text);
  background: var(--surface-alt);
}

.btn-primary {
  background: var(--accent-strong);
  border-color: var(--accent);
  color: #ffffff;
}

.btn-danger {
  background: #991b1b;
  border-color: var(--danger);
  color: #ffffff;
}

:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}

.table-wrap {
  overflow-x: auto;
  scrollbar-gutter: stable;
  border: 1px solid var(--border);
  border-radius: 8px;
}

.table-wrap-spaced {
  margin-bottom: 1rem;
}

table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.85rem;
}

th,
td {
  padding: 0.55rem 0.75rem;
  text-align: left;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
}

th {
  background: #0f172a;
  color: #cbd5e1;
  font-weight: 600;
}

tr:last-child td {
  border-bottom: none;
}

.metrics-grid {
  margin: 0;
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 0.75rem;
}

@container (max-width: 680px) {
  .metrics-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.metric {
  padding: 0.75rem;
  border-radius: 8px;
  background: #0f172a;
  border: 1px solid var(--border);
}

.metric dt {
  font-size: 0.78rem;
  color: var(--muted);
}

.metric dd {
  margin: 0.25rem 0 0;
  font-size: 1.05rem;
  font-weight: 700;
}

.num {
  font-variant-numeric: tabular-nums lining-nums;
}

.muted {
  color: var(--muted);
}

dialog {
  width: min(480px, calc(100vw - 2rem));
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--surface);
  color: var(--text);
  padding: 1.25rem;
}

dialog::backdrop {
  background: rgba(2, 6, 23, 0.75);
}

.footer {
  max-width: 1120px;
  margin: 1.5rem auto 2rem;
  padding: 0 1.25rem;
  font-size: 0.8rem;
  color: var(--muted);
}

@media (max-width: 960px) {
  .layout {
    padding: 0 0.85rem;
  }
}

@media (prefers-reduced-motion: reduce) {
  *,
  *::before,
  *::after {
    animation-duration: 0.01ms !important;
    transition-duration: 0.01ms !important;
    scroll-behavior: auto !important;
  }
}
"#;

pub const APP_JS: &str = r#"/* Strict CSP-safe, textContent-only, write-only control client for QuantVibe Trade Gateway. */
(() => {
  "use strict";

  const banner = document.getElementById("live-banner");
  const healthBadge = document.getElementById("health-badge");
  const killBadge = document.getElementById("kill-badge");
  const credForm = document.getElementById("cred-form");
  const pluginSelect = document.getElementById("cred-plugin");
  const envSelect = document.getElementById("cred-env");
  const profileInput = document.getElementById("cred-profile");
  const apiKeyInput = document.getElementById("cred-api-key");
  const apiSecretInput = document.getElementById("cred-api-secret");
  const apiSecretLabel = document.getElementById("cred-api-secret-label");
  const oauthTokenInput = document.getElementById("cred-access-token");
  const groupOauth = document.getElementById("group-oauth-token");
  const gatewayTokenInput = document.getElementById("gateway-token");
  const credStatusBody = document.getElementById("cred-status-body");
  const pluginsBody = document.getElementById("plugins-body");
  const approvalsBody = document.getElementById("approvals-body");
  const wsPolicyPill = document.getElementById("ws-policy-pill");
  const wsTaxRateInput = document.getElementById("ws-tax-rate");
  const wsImpactSummary = document.getElementById("ws-impact-summary");
  const wsEventsBody = document.getElementById("ws-events-body");
  const alertsBody = document.getElementById("alerts-body");
  const alertDestsBody = document.getElementById("alert-dests-body");
  const alertDestForm = document.getElementById("alert-dest-form");
  const alertDestIdInput = document.getElementById("alert-dest-id");
  const alertDestKindSelect = document.getElementById("alert-dest-kind");
  const alertDestUrlInput = document.getElementById("alert-dest-url");
  const alertDestBearerInput = document.getElementById("alert-dest-bearer");
  const prefsForm = document.getElementById("prefs-form");
  const killDialog = document.getElementById("kill-dialog");
  let lastLoadedPrefs = null;
  let lastWashSaleData = null;

  function normWashSalePolicy(raw) {
    const s = String(raw || "warn").toLowerCase();
    return s === "info" ? "info" : s === "off" ? "off" : "warn";
  }

  function fmtUsdVal(raw) {
    const n = Number(raw);
    const safe = Number.isFinite(n) ? n : 0;
    return "$" + safe.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }

  function renderWashSales() {
    if (!wsImpactSummary || !wsEventsBody) return;
    const data = lastWashSaleData;
    const rawRate = Number(wsTaxRateInput ? wsTaxRateInput.value : 24);
    const ratePct = Number.isFinite(rawRate) ? Math.min(60, Math.max(0, rawRate)) : 24;
    if (!data) {
      wsImpactSummary.textContent = "Wash-sale telemetry unavailable.";
      return;
    }
    const pol = normWashSalePolicy(data.wash_sale_policy);
    if (wsPolicyPill) wsPolicyPill.textContent = pol.toUpperCase();
    wsEventsBody.replaceChildren();
    if (pol === "off" || !data.impact) {
      wsImpactSummary.textContent = "Wash-sale tracking is OFF (switch to Info for UI-only tracking without feeding AI).";
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 8;
      td.className = "muted";
      td.textContent = "Tracking disabled.";
      tr.appendChild(td);
      wsEventsBody.appendChild(tr);
      return;
    }
    const imp = data.impact;
    const total = Number(imp.total_disallowed_loss_usd) || 0;
    const openDef = Number(imp.open_deferred_loss_usd) || 0;
    const activeCd = Number(imp.active_cooldown_loss_usd) || 0;
    const factor = ratePct / 100;
    wsImpactSummary.textContent =
      `Triggered: ${imp.triggered_count || 0} (${imp.fills_analyzed || 0} fills) | ` +
      `Disallowed Loss: ${fmtUsdVal(total)} (Est. Tax Deferred @ ${ratePct}%: ${fmtUsdVal(total * factor)}) | ` +
      `Still Open Basis-Deferred: ${fmtUsdVal(openDef)} (${fmtUsdVal(openDef * factor)}) | ` +
      `Active 30d Loss Window: ${fmtUsdVal(activeCd)}`;
    const events = Array.isArray(imp.events) ? imp.events : [];
    if (events.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 8;
      td.className = "muted";
      td.textContent = "No triggered wash sales in analyzed fills.";
      tr.appendChild(td);
      wsEventsBody.appendChild(tr);
      return;
    }
    for (const ev of events) {
      const tr = document.createElement("tr");
      const dis = Number(ev.disallowed_loss_usd) || 0;
      const off = Number(ev.window_days_offset) || 0;
      appendCell(tr, ev.loss_date_et, "num");
      appendCell(tr, ev.loss_symbol);
      appendCell(tr, ev.replacement_symbol);
      appendCell(tr, `${ev.replacement_date_et} (${off >= 0 ? "+" : ""}${off}d)`, "num");
      appendCell(tr, String(ev.matched_share_equiv), "num");
      appendCell(tr, fmtUsdVal(dis), "num");
      appendCell(tr, fmtUsdVal(dis * factor), "num");
      appendCell(tr, ev.replacement_still_open ? "Open (deferred)" : "Closed");
      wsEventsBody.appendChild(tr);
    }
  }

  function showBanner(msg, isError) {
    banner.textContent = msg;
    banner.className = isError ? "banner error" : "banner";
    banner.hidden = false;
  }

  function authHeaders(isWrite) {
    const headers = { Accept: "application/json" };
    if (isWrite) {
      headers["Content-Type"] = "application/json";
      headers["X-Quant-Gateway"] = "1";
    }
    const tok = gatewayTokenInput.value.trim();
    if (tok) {
      headers["X-Quant-Gateway-Token"] = tok;
    }
    return headers;
  }

  function syncPluginFormFields() {
    const plug = pluginSelect.value;
    const env = envSelect.value;
    profileInput.value = `${plug}-${env}`;
    const isRh = plug === "robinhood";
    groupOauth.hidden = !isRh;
    apiSecretLabel.textContent = isRh
      ? "Robinhood Base64 Ed25519 Private Key (Write-Only)"
      : "Alpaca API Secret Key (Write-Only)";
    apiSecretInput.placeholder = isRh
      ? "Base64 32-byte Ed25519 seed (never shown again)"
      : "Enter secret (never shown again after save)";
  }

  function appendCell(tr, text, className) {
    const td = document.createElement("td");
    td.textContent = text;
    if (className) {
      td.className = className;
    }
    tr.appendChild(td);
  }

  async function refreshAll() {
    try {
      const hResp = await fetch("/healthz", { headers: authHeaders(false) });
      const health = await hResp.json();
      healthBadge.textContent = health.ok
        ? `Gateway OK (${health.environment})`
        : "Gateway Degraded";
      healthBadge.className = health.ok ? "pill pill-ok" : "pill pill-danger";

      const armed = Boolean(health.kill_switch_enabled);
      killBadge.textContent = armed ? "Kill Switch: ARMED" : "Kill Switch: Disarmed";
      killBadge.className = armed ? "pill pill-danger" : "pill pill-ok";
    } catch (_err) {
      healthBadge.textContent = "Gateway unreachable";
      healthBadge.className = "pill pill-danger";
    }

    try {
      const pResp = await fetch("/v1/plugins", { headers: authHeaders(false) });
      if (pResp.ok) {
        const data = await pResp.json();
        pluginsBody.replaceChildren();
        const items = Array.isArray(data.plugins) ? data.plugins : [];
        if (items.length === 0) {
          const tr = document.createElement("tr");
          const td = document.createElement("td");
          td.colSpan = 6;
          td.className = "muted";
          td.textContent = "No plugins registered.";
          tr.appendChild(td);
          pluginsBody.appendChild(tr);
        } else {
          for (const p of items) {
            const tr = document.createElement("tr");
            appendCell(tr, p.id);
            appendCell(tr, p.name);
            appendCell(tr, p.transport);
            appendCell(tr, p.environment);
            appendCell(tr, p.protocol_version);
            const caps = [];
            if (p.capabilities && p.capabilities.supports_equities) caps.push("equities");
            if (p.capabilities && p.capabilities.supports_options) caps.push("options");
            if (p.capabilities && p.capabilities.supports_fractional) caps.push("fractional");
            if (p.capabilities && p.capabilities.supports_extended_hours) caps.push("extended");
            appendCell(tr, caps.join(", ") || "basic");
            pluginsBody.appendChild(tr);
          }
        }
      }
    } catch (_err) {}

    try {
      const cResp = await fetch("/v1/credentials/status", { headers: authHeaders(false) });
      if (cResp.ok) {
        const data = await cResp.json();
        credStatusBody.replaceChildren();
        const profiles = Array.isArray(data.profiles) ? data.profiles : [];
        if (profiles.length === 0) {
          const tr = document.createElement("tr");
          const td = document.createElement("td");
          td.colSpan = 7;
          td.className = "muted";
          td.textContent = "No credential profiles saved yet.";
          tr.appendChild(td);
          credStatusBody.appendChild(tr);
        } else {
          for (const st of profiles) {
            const tr = document.createElement("tr");
            appendCell(tr, st.profile_id);
            appendCell(tr, st.plugin_id);
            appendCell(tr, st.environment);
            appendCell(tr, (st.field_names || []).join(", "));
            appendCell(tr, String(st.revision), "num");
            appendCell(tr, "Never (write-only)");
            appendCell(tr, st.updated_at_utc, "num");
            credStatusBody.appendChild(tr);
          }
        }
      }
    } catch (_err) {}

    try {
      const aResp = await fetch("/v1/account", { headers: authHeaders(false) });
      if (aResp.ok) {
        const acct = await aResp.json();
        document.getElementById("m-acct").textContent = `${acct.plugin_id} (${acct.account_label || acct.status})`;
        document.getElementById("m-equity").textContent = `$${acct.equity}`;
        document.getElementById("m-cash").textContent = `$${acct.cash}`;
        document.getElementById("m-bp").textContent = `$${acct.buying_power}`;
      }
    } catch (_err) {}

    try {
      const prResp = await fetch("/v1/preferences", { headers: authHeaders(false) });
      if (prResp.ok) {
        const prefs = await prResp.json();
        lastLoadedPrefs = prefs;
        document.getElementById("pref-max-notional").value = String(prefs.max_order_notional || "25000");
        document.getElementById("pref-max-pos-pct").value = String(prefs.max_single_position_pct || "0.25");
        document.getElementById("pref-max-daily-loss").value = String(prefs.max_daily_loss || "2500");
        document.getElementById("pref-max-drawdown").value = String(prefs.max_drawdown_pct || "0.15");
        document.getElementById("pref-max-orders-day").value = String(prefs.max_orders_per_day ?? 100);
        document.getElementById("pref-allowed-symbols").value = (prefs.allowed_symbols || []).join(", ");
        document.getElementById("pref-blocked-symbols").value = (prefs.blocked_symbols || []).join(", ");
        document.getElementById("pref-approval-threshold").value = prefs.approval_threshold_usd ? String(prefs.approval_threshold_usd) : "";
        document.getElementById("pref-target-invested-cap").value = prefs.target_invested_cap_usd != null ? String(prefs.target_invested_cap_usd) : "";
        document.getElementById("pref-wash-sale-policy").value = normWashSalePolicy(prefs.wash_sale_policy);
        document.getElementById("pref-require-bracket").checked = Boolean(prefs.require_bracket_on_entry ?? true);
        document.getElementById("pref-require-approval").checked = Boolean(prefs.require_approval);
        document.getElementById("pref-allow-equities").checked = Boolean(prefs.allow_equities ?? true);
        document.getElementById("pref-allow-options").checked = Boolean(prefs.allow_options);
        document.getElementById("pref-allow-short").checked = Boolean(prefs.allow_short_equity);
        document.getElementById("pref-allow-extended").checked = Boolean(prefs.allow_extended_hours ?? true);
      }
    } catch (_err) {}

    try {
      const apResp = await fetch("/v1/approvals", { headers: authHeaders(false) });
      if (apResp.ok) {
        const data = await apResp.json();
        approvalsBody.replaceChildren();
        const items = Array.isArray(data.approvals) ? data.approvals : [];
        if (items.length === 0) {
          const tr = document.createElement("tr");
          const td = document.createElement("td");
          td.colSpan = 6;
          td.className = "muted";
          td.textContent = "No pending approvals.";
          tr.appendChild(td);
          approvalsBody.appendChild(tr);
        } else {
          for (const ap of items) {
            const tr = document.createElement("tr");
            appendCell(tr, ap.approval_id);
            appendCell(tr, ap.canonical_symbol);
            appendCell(tr, ap.estimated_notional ? `$${ap.estimated_notional}` : "--", "num");
            appendCell(tr, ap.status);
            appendCell(tr, ap.reason);
            const actTd = document.createElement("td");
            if (ap.status === "pending") {
              const approveBtn = document.createElement("button");
              approveBtn.type = "button";
              approveBtn.className = "btn btn-primary";
              approveBtn.textContent = "Approve";
              approveBtn.addEventListener("click", () => resolveApproval(ap.approval_id, true));
              const rejectBtn = document.createElement("button");
              rejectBtn.type = "button";
              rejectBtn.className = "btn btn-danger";
              rejectBtn.textContent = "Reject";
              rejectBtn.addEventListener("click", () => resolveApproval(ap.approval_id, false));
              actTd.appendChild(approveBtn);
              actTd.appendChild(document.createTextNode(" "));
              actTd.appendChild(rejectBtn);
            } else {
              actTd.textContent = ap.broker_order_id || ap.resolution_note || "resolved";
            }
            tr.appendChild(actTd);
            approvalsBody.appendChild(tr);
          }
        }
      }
    } catch (_err) {}

    try {
      const adResp = await fetch("/v1/alerts/destinations/status", { headers: authHeaders(false) });
      if (adResp.ok) {
        const data = await adResp.json();
        alertDestsBody.replaceChildren();
        const dests = Array.isArray(data.destinations) ? data.destinations : [];
        if (dests.length === 0) {
          const tr = document.createElement("tr");
          const td = document.createElement("td");
          td.colSpan = 5;
          td.className = "muted";
          td.textContent = "No alert destinations configured yet.";
          tr.appendChild(td);
          alertDestsBody.appendChild(tr);
        } else {
          for (const d of dests) {
            const tr = document.createElement("tr");
            appendCell(tr, d.destination_id);
            appendCell(tr, d.kind);
            appendCell(tr, d.enabled ? "yes" : "no");
            appendCell(tr, "Never (write-only)");
            appendCell(tr, d.updated_at_utc, "num");
            alertDestsBody.appendChild(tr);
          }
        }
      }
    } catch (_err) {}

    try {
      const alResp = await fetch("/v1/alerts?limit=25", { headers: authHeaders(false) });
      if (alResp.ok) {
        const data = await alResp.json();
        alertsBody.replaceChildren();
        const items = Array.isArray(data.alerts) ? data.alerts : [];
        if (items.length === 0) {
          const tr = document.createElement("tr");
          const td = document.createElement("td");
          td.colSpan = 4;
          td.className = "muted";
          td.textContent = "No alerts recorded yet.";
          tr.appendChild(td);
          alertsBody.appendChild(tr);
        } else {
          for (const al of items) {
            const tr = document.createElement("tr");
            appendCell(tr, al.occurred_at_utc, "num");
            appendCell(tr, al.kind);
            appendCell(tr, al.symbol || "--");
            appendCell(tr, al.detail);
            alertsBody.appendChild(tr);
          }
        }
      }
    } catch (_err) {}

    try {
      const wsResp = await fetch("/v1/wash-sales", { headers: authHeaders(false) });
      if (wsResp.ok) {
        lastWashSaleData = await wsResp.json();
        renderWashSales();
      }
    } catch (_err) {}
  }

  async function resolveApproval(approvalId, approve) {
    const suffix = approve ? "approve" : "reject";
    try {
      const resp = await fetch(`/v1/approvals/${encodeURIComponent(approvalId)}/${suffix}`, {
        method: "POST",
        headers: authHeaders(true),
        body: JSON.stringify({ note: approve ? "approved via local UI" : "rejected via local UI" }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showBanner(data.detail || `Failed to ${suffix} order.`, true);
        return;
      }
      showBanner(`Approval ${approvalId} ${approve ? "approved and submitted" : "rejected"}.`, false);
      await refreshAll();
    } catch (_err) {
      showBanner("Network error resolving approval.", true);
    }
  }

  prefsForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const allowedRaw = document.getElementById("pref-allowed-symbols").value.trim();
    const allowedSymbols = allowedRaw ? allowedRaw.split(",").map((s) => s.trim()).filter(Boolean) : [];
    const blockedRaw = document.getElementById("pref-blocked-symbols").value.trim();
    const blockedSymbols = blockedRaw ? blockedRaw.split(",").map((s) => s.trim()).filter(Boolean) : [];
    const threshRaw = document.getElementById("pref-approval-threshold").value.trim();
    const targetCapRaw = document.getElementById("pref-target-invested-cap").value.trim();
    const maxOrdersVal = Number.parseInt(document.getElementById("pref-max-orders-day").value.trim(), 10);
    const payload = {
      allowed_symbols: allowedSymbols,
      blocked_symbols: blockedSymbols,
      allow_equities: document.getElementById("pref-allow-equities").checked,
      allow_options: document.getElementById("pref-allow-options").checked,
      allow_short_equity: document.getElementById("pref-allow-short").checked,
      allow_extended_hours: document.getElementById("pref-allow-extended").checked,
      allow_fractional_shares: lastLoadedPrefs ? Boolean(lastLoadedPrefs.allow_fractional_shares) : true,
      allow_naked_short_calls: lastLoadedPrefs ? Boolean(lastLoadedPrefs.allow_naked_short_calls) : false,
      max_order_notional: document.getElementById("pref-max-notional").value.trim(),
      max_single_position_pct: document.getElementById("pref-max-pos-pct").value.trim(),
      max_daily_loss: document.getElementById("pref-max-daily-loss").value.trim(),
      max_drawdown_pct: document.getElementById("pref-max-drawdown").value.trim(),
      max_orders_per_day: Number.isFinite(maxOrdersVal) && maxOrdersVal >= 0 ? maxOrdersVal : 100,
      require_approval: document.getElementById("pref-require-approval").checked,
      approval_threshold_usd: threshRaw || null,
      target_invested_cap_usd: targetCapRaw !== "" ? targetCapRaw : null,
      require_bracket_on_entry: document.getElementById("pref-require-bracket").checked,
      wash_sale_policy: normWashSalePolicy(document.getElementById("pref-wash-sale-policy").value),
    };
    try {
      const resp = await fetch("/v1/preferences", {
        method: "PUT",
        headers: authHeaders(true),
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showBanner(data.detail || "Failed saving trading preferences.", true);
        return;
      }
      lastLoadedPrefs = data;
      showBanner("Saved persistent gateway trading preferences.", false);
      await refreshAll();
    } catch (_err) {
      showBanner("Network error saving trading preferences.", true);
    }
  });

  alertDestForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const payload = {
      destination_id: alertDestIdInput.value.trim(),
      kind: alertDestKindSelect.value,
      endpoint_url: alertDestUrlInput.value.trim(),
      bearer_token: alertDestBearerInput.value.trim() || null,
      enabled: true,
      allow_loopback_http: false,
    };
    try {
      const resp = await fetch("/v1/alerts/destinations", {
        method: "POST",
        headers: authHeaders(true),
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      alertDestUrlInput.value = "";
      alertDestBearerInput.value = "";
      if (!resp.ok) {
        showBanner(data.detail || "Failed saving alert destination.", true);
        return;
      }
      showBanner(
        `Saved write-only alert destination "${data.destination.destination_id}". Endpoint URL & token cannot be viewed again.`,
        false
      );
      await refreshAll();
    } catch (_err) {
      alertDestUrlInput.value = "";
      alertDestBearerInput.value = "";
      showBanner("Network error saving alert destination.", true);
    }
  });

  credForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const fields = {};
    const plug = pluginSelect.value;
    if (apiKeyInput.value.trim()) fields.api_key = apiKeyInput.value.trim();
    if (apiSecretInput.value.trim()) {
      if (plug === "robinhood") {
        fields.private_key_b64 = apiSecretInput.value.trim();
      } else {
        fields.api_secret = apiSecretInput.value.trim();
      }
    }
    if (oauthTokenInput.value.trim()) fields.access_token = oauthTokenInput.value.trim();

    if (Object.keys(fields).length === 0) {
      showBanner("Provide at least one credential field before saving.", true);
      return;
    }

    const payload = {
      profile_id: profileInput.value.trim(),
      plugin_id: pluginSelect.value,
      environment: envSelect.value,
      fields,
    };

    try {
      const resp = await fetch("/v1/credentials", {
        method: "POST",
        headers: authHeaders(true),
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      // Immediately wipe every secret input from DOM memory regardless of response outcome.
      apiKeyInput.value = "";
      apiSecretInput.value = "";
      oauthTokenInput.value = "";

      if (!resp.ok) {
        showBanner(data.detail || "Failed saving credentials.", true);
        return;
      }
      showBanner(
        `Saved write-only profile "${data.status.profile_id}" (rev ${data.status.revision}). Secrets cannot be viewed again.`,
        false
      );
      await refreshAll();
    } catch (_err) {
      apiKeyInput.value = "";
      apiSecretInput.value = "";
      oauthTokenInput.value = "";
      showBanner("Network error saving credentials.", true);
    }
  });

  async function toggleKillSwitch(enabled) {
    const reason = document.getElementById("kill-reason").value.trim();
    const allowCloses = document.getElementById("kill-allow-closes").checked;
    try {
      const resp = await fetch("/v1/kill-switch", {
        method: "POST",
        headers: authHeaders(true),
        body: JSON.stringify({
          enabled,
          reason,
          allow_risk_reducing_closes: allowCloses,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showBanner(data.detail || "Failed updating kill switch.", true);
        return;
      }
      killDialog.close();
      showBanner(
        data.enabled ? "Kill switch ARMED — opening orders blocked." : "Kill switch disarmed.",
        data.enabled
      );
      await refreshAll();
    } catch (_err) {
      showBanner("Network error updating kill switch.", true);
    }
  }

  if (wsTaxRateInput) wsTaxRateInput.addEventListener("input", renderWashSales);
  pluginSelect.addEventListener("change", syncPluginFormFields);
  envSelect.addEventListener("change", syncPluginFormFields);
  document.getElementById("refresh-btn").addEventListener("click", refreshAll);
  document.getElementById("open-kill-dialog").addEventListener("click", () => killDialog.showModal());
  document.getElementById("arm-kill-btn").addEventListener("click", () => toggleKillSwitch(true));
  document.getElementById("disarm-kill-btn").addEventListener("click", () => toggleKillSwitch(false));

  syncPluginFormFields();
  refreshAll();
})();
"#;
