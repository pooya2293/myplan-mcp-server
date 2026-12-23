import { Check, Copy } from 'lucide-react';
import { useState } from 'react';
import { ENV_VARIABLES } from '../data/serverCatalog';

const DEPLOY_CMD = `gcloud run deploy myplan-mcp-server \\
  --source ./myplan-mcp-server \\
  --region europe-west2 \\
  --allow-unauthenticated \\
  --set-env-vars "NODE_ENV=production,FIREBASE_PROJECT_ID=YOUR_PROJECT_ID,PUBLIC_BASE_URL=https://YOUR_SERVICE_URL,MYPLAN_SCHEMA_VERIFIED=false" \\
  --set-secrets "GOOGLE_OAUTH_CLIENT_ID=...,GOOGLE_OAUTH_CLIENT_SECRET=...,TOKEN_SIGNING_SECRET=..."`;

const OAUTH_ENDPOINTS = [
  { method: 'GET', path: '/.well-known/oauth-authorization-server', purpose: 'RFC 8414 discovery metadata for ChatGPT' },
  { method: 'GET', path: '/.well-known/oauth-protected-resource', purpose: 'RFC 9728 resource & scope metadata' },
  { method: 'POST', path: '/oauth/register', purpose: 'Dynamic Client Registration (RFC 7591)' },
  { method: 'GET', path: '/oauth/authorize', purpose: 'Starts PKCE S256 flow and redirects to Google Sign-In' },
  { method: 'GET', path: '/oauth/google/callback', purpose: 'Verifies Google ID token and links to existing Firebase UID' },
  { method: 'POST', path: '/oauth/token', purpose: 'Exchanges auth code (PKCE) or rotates refresh tokens' },
  { method: 'POST', path: '/oauth/revoke', purpose: 'RFC 7009 token revocation (revokes full token family)' },
  { method: 'POST', path: '/confirmations/approve', purpose: 'Owning-user approval endpoint for HIGH_IMPACT challenges' },
  { method: 'POST', path: '/mcp', purpose: 'Authenticated stateless Streamable HTTP MCP transport' },
];

export function OAuthDeployView() {
  const [copiedCmd, setCopiedCmd] = useState(false);

  const handleCopyDeploy = async () => {
    await navigator.clipboard.writeText(DEPLOY_CMD);
    setCopiedCmd(true);
    window.setTimeout(() => setCopiedCmd(false), 1800);
  };

  return (
    <div className="space-y-8">
      <div className="border-b border-slate-200 pb-6">
        <p className="text-xs font-medium text-teal-700 mb-2">OAuth 2.1 · HTTPS · ChatGPT</p>
        <h2 className="text-2xl font-semibold tracking-tight text-slate-900">
          Authentication flow, environment variables, and deployment
        </h2>
        <p className="mt-2 max-w-3xl text-sm leading-relaxed text-slate-600">
          Uses Authorization Code with mandatory PKCE (<code className="font-mono text-xs text-slate-800">S256</code>), short-lived opaque access tokens stored as SHA-256 hashes, rotating refresh tokens with replay detection, and strict mapping to the existing MyPlan Firebase Auth UID.
        </p>
      </div>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200">
          <h3 className="text-base font-semibold text-slate-900">HTTP & OAuth 2.1 endpoints</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 border-b border-slate-200 text-xs font-medium text-slate-500">
                <th className="py-3 pl-5 pr-3">Method</th>
                <th className="py-3 px-3">Path</th>
                <th className="py-3 pl-3 pr-5">Purpose</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {OAUTH_ENDPOINTS.map((ep) => (
                <tr key={`${ep.method}-${ep.path}`} className="hover:bg-slate-50">
                  <td className="py-3 pl-5 pr-3 font-mono font-medium text-slate-700 whitespace-nowrap">{ep.method}</td>
                  <td className="py-3 px-3 font-mono text-slate-900 whitespace-nowrap">{ep.path}</td>
                  <td className="py-3 pl-3 pr-5 text-slate-600">{ep.purpose}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200">
          <h3 className="text-base font-semibold text-slate-900">Required environment variables</h3>
          <p className="text-xs text-slate-500 mt-0.5">Declared in <code className="font-mono">myplan-mcp-server/.env.example</code>. Never commit real secrets or service account JSON files.</p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 border-b border-slate-200 text-xs font-medium text-slate-500">
                <th className="py-3 pl-5 pr-3">Variable</th>
                <th className="py-3 px-3">Required</th>
                <th className="py-3 px-3">Sensitive</th>
                <th className="py-3 pl-3 pr-5">Description</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {ENV_VARIABLES.map((v) => (
                <tr key={v.name} className="hover:bg-slate-50">
                  <td className="py-3 pl-5 pr-3 font-mono font-medium text-slate-900 whitespace-nowrap">{v.name}</td>
                  <td className="py-3 px-3 text-slate-700 whitespace-nowrap">{v.required ? 'Yes' : 'Optional'}</td>
                  <td className="py-3 px-3 text-slate-700 whitespace-nowrap">{v.secret ? 'Secret manager' : 'Config'}</td>
                  <td className="py-3 pl-3 pr-5 text-slate-600">{v.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
        <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
          <div className="flex items-center justify-between gap-4">
            <h3 className="text-base font-semibold text-slate-900">HTTPS deployment (Cloud Run)</h3>
            <button
              type="button"
              onClick={handleCopyDeploy}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {copiedCmd ? <Check className="w-3.5 h-3.5 text-teal-700" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedCmd ? 'Copied' : 'Copy command'}
            </button>
          </div>
          <pre className="bg-slate-950 text-slate-100 rounded-md p-4 text-xs font-mono overflow-x-auto leading-relaxed">
            {DEPLOY_CMD}
          </pre>
          <p className="text-xs text-slate-500">
            Do not deploy or enable <code className="font-mono text-slate-700">MYPLAN_SCHEMA_VERIFIED=true</code> until Phase 1 inspection is approved.
          </p>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
          <h3 className="text-base font-semibold text-slate-900">Connect to ChatGPT</h3>
          <ol className="space-y-3 text-sm text-slate-700 list-decimal list-inside">
            <li>
              In the same Google Cloud / Firebase project, create a Web OAuth 2.0 Client ID with redirect URI <code className="font-mono text-xs text-slate-900">https://&lt;your-domain&gt;/oauth/google/callback</code>.
            </li>
            <li>
              Open ChatGPT connector settings and add a custom remote MCP server pointing to <code className="font-mono text-xs text-slate-900">https://&lt;your-domain&gt;/mcp</code>.
            </li>
            <li>
              Select OAuth authentication. ChatGPT reads discovery metadata automatically from the well-known endpoints above.
            </li>
            <li>
              Sign in with the Google account linked to your existing MyPlan Android app and verify read-only tools first.
            </li>
          </ol>
        </div>
      </section>
    </div>
  );
}
