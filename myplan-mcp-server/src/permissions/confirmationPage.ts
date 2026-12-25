import type { ConfirmationDisplayDetails, ConfirmationStatus } from './confirmationStore.js';

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function formatExpiry(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toUTCString();
}

const SHARED_STYLES = `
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
    max-width: 480px;
    background: #1e293b;
    border: 1px solid #334155;
    border-radius: 16px;
    padding: 32px;
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.35);
  }
  .card-danger { border-color: #991b1b; }
  .card-success { border-color: #166534; }
  .brand {
    font-size: 13px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: #38bdf8;
    margin-bottom: 12px;
  }
  .brand-danger { color: #f87171; }
  .brand-success { color: #4ade80; }
  .brand-muted { color: #94a3b8; }
  h1 {
    font-size: 22px;
    line-height: 1.25;
    margin: 0 0 12px;
  }
  p {
    margin: 0 0 16px;
    font-size: 14px;
    line-height: 1.6;
    color: #cbd5e1;
  }
  .summary-box {
    background: #0f172a;
    border: 1px solid #334155;
    border-radius: 12px;
    padding: 16px;
    margin: 16px 0 20px;
  }
  .meta-row {
    display: flex;
    justify-content: space-between;
    gap: 12px;
    font-size: 13px;
    padding: 6px 0;
    border-bottom: 1px solid #1e293b;
  }
  .meta-row:last-child { border-bottom: 0; }
  .meta-label { color: #94a3b8; flex-shrink: 0; }
  .meta-value { color: #f8fafc; font-weight: 600; text-align: right; word-break: break-word; }
  .warning {
    padding: 12px 14px;
    border-radius: 10px;
    background: rgba(248, 113, 113, 0.12);
    border: 1px solid rgba(248, 113, 113, 0.35);
    font-size: 13px;
    line-height: 1.5;
    color: #fecaca;
    margin-bottom: 20px;
  }
  .warning ul {
    margin: 8px 0 0;
    padding-left: 18px;
  }
  .warning li + li { margin-top: 4px; }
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
  .actions {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  button {
    width: 100%;
    appearance: none;
    border: 0;
    border-radius: 10px;
    padding: 13px 18px;
    font-size: 15px;
    font-weight: 600;
    cursor: pointer;
  }
  .btn-primary { background: #f8fafc; color: #0f172a; }
  .btn-primary:hover { background: #e2e8f0; }
  .btn-danger { background: #dc2626; color: #ffffff; }
  .btn-danger:hover { background: #b91c1c; }
  .btn-secondary { background: #334155; color: #f8fafc; }
  .btn-secondary:hover { background: #475569; }
  .footer {
    margin: 18px 0 0;
    font-size: 12px;
    line-height: 1.5;
    color: #94a3b8;
    text-align: center;
  }
`;

export function renderConfirmationVerifyPage(params: { rawToken: string }): string {
  const safeToken = escapeHtml(params.rawToken);

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Verify Account — MyPlan</title>
    <style>${SHARED_STYLES}</style>
  </head>
  <body>
    <main class="card">
      <div class="brand">MyPlan Security Check</div>
      <h1>Verify your MyPlan account</h1>
      <p>A sensitive action was requested from your connected assistant. Before showing details or asking for your decision, verify ownership of your MyPlan account.</p>
      <div class="note">
        Sign in with the Google account linked to your MyPlan app. Opening this link alone does <strong>not</strong> approve or run any action.
      </div>
      <form method="POST" action="/confirmations/auth/start">
        <input type="hidden" name="token" value="${safeToken}" />
        <button class="btn-primary" type="submit">Continue with Google</button>
      </form>
      <p class="footer">No action will be executed unless you explicitly click Approve on the next screen.</p>
    </main>
  </body>
</html>`;
}

export function renderConfirmationReviewPage(params: {
  summary: string;
  details: ConfirmationDisplayDetails;
  expiresAt: string;
  csrfToken: string;
}): string {
  const safeTitle = escapeHtml(params.details.operationTitle);
  const safeTarget = escapeHtml(params.details.targetLabel);
  const safeSummary = escapeHtml(params.summary);
  const safeExpiry = escapeHtml(formatExpiry(params.expiresAt));
  const safeCsrf = escapeHtml(params.csrfToken);

  const metaRows: string[] = [
    `<div class="meta-row"><span class="meta-label">Target</span><span class="meta-value">${safeTarget}</span></div>`,
  ];
  if (params.details.targetDate) {
    metaRows.push(
      `<div class="meta-row"><span class="meta-label">Date</span><span class="meta-value">${escapeHtml(params.details.targetDate)}</span></div>`,
    );
  }
  if (typeof params.details.affectedCount === 'number') {
    metaRows.push(
      `<div class="meta-row"><span class="meta-label">Existing items replaced</span><span class="meta-value">${params.details.affectedCount}</span></div>`,
    );
  }
  if (typeof params.details.newActivityCount === 'number') {
    metaRows.push(
      `<div class="meta-row"><span class="meta-label">New activities</span><span class="meta-value">${params.details.newActivityCount}</span></div>`,
    );
  }
  metaRows.push(
    `<div class="meta-row"><span class="meta-label">Expires</span><span class="meta-value">${safeExpiry}</span></div>`,
  );

  const consequenceItems = params.details.consequences
    .map((line) => `<li>${escapeHtml(line)}</li>`)
    .join('');

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Confirm Action — MyPlan</title>
    <style>${SHARED_STYLES}</style>
  </head>
  <body>
    <main class="card card-danger">
      <div class="brand brand-danger">Action Required</div>
      <h1>${safeTitle}</h1>
      <p>${safeSummary}</p>
      <div class="summary-box">${metaRows.join('')}</div>
      <div class="warning">
        <strong>Consequences</strong>
        <ul>${consequenceItems}</ul>
      </div>
      <div class="actions">
        <form method="POST" action="/confirmations/decision">
          <input type="hidden" name="csrf" value="${safeCsrf}" />
          <input type="hidden" name="decision" value="approve" />
          <button class="btn-danger" type="submit">Approve and allow once</button>
        </form>
        <form method="POST" action="/confirmations/decision">
          <input type="hidden" name="csrf" value="${safeCsrf}" />
          <input type="hidden" name="decision" value="reject" />
          <button class="btn-secondary" type="submit">Reject and cancel</button>
        </form>
      </div>
      <p class="footer">This confirmation is single-use and authorizes only the exact operation listed above.</p>
    </main>
  </body>
</html>`;
}

export function renderConfirmationStatusPage(params: {
  status: ConfirmationStatus | 'wrong_account' | 'invalid';
  title: string;
  message: string;
}): string {
  const safeTitle = escapeHtml(params.title);
  const safeMessage = escapeHtml(params.message);

  let cardClass = 'card';
  let brandClass = 'brand brand-muted';
  let label = 'MyPlan';

  if (params.status === 'approved') {
    cardClass = 'card card-success';
    brandClass = 'brand brand-success';
    label = 'Approved';
  } else if (params.status === 'wrong_account' || params.status === 'invalid') {
    cardClass = 'card card-danger';
    brandClass = 'brand brand-danger';
    label = 'Access Denied';
  } else if (params.status === 'rejected') {
    label = 'Rejected';
  } else if (params.status === 'expired') {
    label = 'Expired';
  } else if (params.status === 'consumed') {
    label = 'Already Used';
  }

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>${safeTitle} — MyPlan</title>
    <style>${SHARED_STYLES}</style>
  </head>
  <body>
    <main class="${cardClass}">
      <div class="${brandClass}">${label}</div>
      <h1>${safeTitle}</h1>
      <p>${safeMessage}</p>
    </main>
  </body>
</html>`;
}
