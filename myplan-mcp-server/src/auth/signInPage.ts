import type { OAuthScope } from './types.js';

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

const SCOPE_LABELS: Record<OAuthScope, string> = {
  openid: 'Verify your connected MyPlan identity using an opaque identifier',
  email: 'Read your verified email address for account identification',
  'myplan:read': 'Read your MyPlan profile, goals, schedules, and statistics',
  'myplan:write': 'Create, update, and delete MyPlan activities (permanent deletions require confirmation)',
};

export const SIGN_IN_CSP_HEADER =
  "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self' https://accounts.google.com; frame-ancestors 'none'; base-uri 'none'";

export function renderGoogleSignInPage(params: {
  clientName: string;
  scopes: OAuthScope[];
  pendingState: string;
}): string {
  const safeClient = escapeHtml(params.clientName || 'ChatGPT');
  const safeState = escapeHtml(params.pendingState);
  const scopeItems = params.scopes
    .map((scope) => `<li>${escapeHtml(SCOPE_LABELS[scope] ?? scope)}</li>`)
    .join('');

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Sign in to MyPlan</title>
    <style>
      :root { color-scheme: light dark; }
      * { box-sizing: border-box; }
      body {
        margin: 0;
        min-height: 100vh;
        display: grid;
        place-items: center;
        padding: 24px;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        background: #0f172a;
        color: #f8fafc;
      }
      .card {
        width: 100%;
        max-width: 440px;
        background: #1e293b;
        border: 1px solid #334155;
        border-radius: 16px;
        padding: 32px;
        box-shadow: 0 24px 60px rgba(0, 0, 0, 0.35);
      }
      .brand {
        font-size: 13px;
        font-weight: 600;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: #38bdf8;
        margin-bottom: 12px;
      }
      h1 {
        font-size: 24px;
        line-height: 1.25;
        margin: 0 0 12px;
      }
      p {
        margin: 0 0 16px;
        font-size: 14px;
        line-height: 1.6;
        color: #cbd5e1;
      }
      .note {
        padding: 12px 14px;
        border-radius: 10px;
        background: rgba(56, 189, 248, 0.12);
        border: 1px solid rgba(56, 189, 248, 0.3);
        font-size: 13px;
        line-height: 1.5;
        color: #e0f2fe;
        margin-bottom: 20px;
      }
      ul {
        margin: 0 0 24px;
        padding-left: 18px;
        font-size: 13px;
        line-height: 1.6;
        color: #e2e8f0;
      }
      li + li { margin-top: 6px; }
      button {
        width: 100%;
        appearance: none;
        border: 0;
        border-radius: 10px;
        padding: 13px 18px;
        font-size: 15px;
        font-weight: 600;
        background: #f8fafc;
        color: #0f172a;
        cursor: pointer;
        transition: transform 0.12s ease, background 0.12s ease;
      }
      button:hover { background: #e2e8f0; }
      button:active { transform: translateY(1px); }
      .footer {
        margin-top: 18px;
        font-size: 12px;
        line-height: 1.5;
        color: #94a3b8;
        text-align: center;
      }
    </style>
  </head>
  <body>
    <main class="card">
      <div class="brand">MyPlan</div>
      <h1>Connect ${safeClient} to your MyPlan account</h1>
      <p>Sign in with the Google account registered in your existing MyPlan Android app.</p>
      <div class="note">
        This Google account does <strong>not</strong> need to match the account you use in ChatGPT.
        Access is granted only to an existing, active MyPlan account.
      </div>
      <ul>${scopeItems}</ul>
      <form method="POST" action="/oauth/google/start">
        <input type="hidden" name="state" value="${safeState}" />
        <button type="submit">Continue with Google</button>
      </form>
      <p class="footer">
        You can revoke this connection at any time. No new MyPlan account will be created.
      </p>
    </main>
  </body>
</html>`;
}

export function renderOAuthErrorPage(params: { title: string; message: string }): string {
  const safeTitle = escapeHtml(params.title);
  const safeMessage = escapeHtml(params.message);

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>${safeTitle} — MyPlan</title>
    <style>
      * { box-sizing: border-box; }
      body {
        margin: 0;
        min-height: 100vh;
        display: grid;
        place-items: center;
        padding: 24px;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        background: #0f172a;
        color: #f8fafc;
      }
      .card {
        width: 100%;
        max-width: 440px;
        background: #1e293b;
        border: 1px solid #7f1d1d;
        border-radius: 16px;
        padding: 32px;
      }
      .brand {
        font-size: 13px;
        font-weight: 600;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: #f87171;
        margin-bottom: 12px;
      }
      h1 { font-size: 22px; margin: 0 0 12px; }
      p { margin: 0; font-size: 14px; line-height: 1.6; color: #cbd5e1; }
    </style>
  </head>
  <body>
    <main class="card">
      <div class="brand">MyPlan</div>
      <h1>${safeTitle}</h1>
      <p>${safeMessage}</p>
    </main>
  </body>
</html>`;
}
