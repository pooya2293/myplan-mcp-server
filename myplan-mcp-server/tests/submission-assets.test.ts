import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import type { Server } from 'node:http';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { OAuthService } from '../src/auth/oauthService.js';
import { OAuthTokenStore } from '../src/auth/tokenStore.js';
import { EnvValidationError, loadConfig } from '../src/config/env.js';
import {
  VERIFIED_FIREBASE_PROJECT_ID,
  VERIFIED_FIRESTORE_DATABASE_ID,
} from '../src/firebase/schema.mapping.js';
import { ConfirmationStore } from '../src/permissions/confirmationStore.js';
import { TOOL_PERMISSION_RULES } from '../src/permissions/policy.js';
import { UserTimezoneStore } from '../src/preferences/timezoneStore.js';
import { createApp } from '../src/server/createApp.js';
import { IdempotencyStore } from '../src/validation/idempotency.js';
import { FakeMyPlanRepository } from './helpers/fakeRepository.js';

const TESTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(TESTS_DIR, '..');

function makeConfig(overrides: Record<string, string | undefined> = {}) {
  return loadConfig({
    NODE_ENV: 'production',
    PORT: '8080',
    PUBLIC_BASE_URL: 'https://myplan-mcp.example.com',
    FIREBASE_PROJECT_ID: VERIFIED_FIREBASE_PROJECT_ID,
    FIRESTORE_DATABASE_ID: VERIFIED_FIRESTORE_DATABASE_ID,
    GOOGLE_OAUTH_CLIENT_ID: 'test-google-client-id.apps.googleusercontent.com',
    GOOGLE_OAUTH_CLIENT_SECRET: 'test-google-client-secret-placeholder',
    TOKEN_SIGNING_SECRET: '0123456789abcdef0123456789abcdef',
    OAUTH_ENABLE_DEV_CALLBACKS: 'false',
    OAUTH_ALLOWED_REDIRECT_URIS: 'https://chatgpt.example.com/oauth/callback',
    OAUTH_ALLOWED_REDIRECT_PREFIXES: '',
    MYPLAN_SCHEMA_VERIFIED: 'false',
    ...overrides,
  });
}

async function withServer(
  app: ReturnType<typeof createApp>,
  fn: (baseUrl: string) => Promise<void>,
): Promise<void> {
  const server = await new Promise<Server>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  try {
    const addr = server.address();
    assert.ok(addr && typeof addr !== 'string');
    await fn(`http://127.0.0.1:${addr.port}`);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

function buildTestApp(config: ReturnType<typeof makeConfig>) {
  return createApp({
    config,
    oauth: new OAuthService(config, new OAuthTokenStore(), null),
    tools: {
      repository: new FakeMyPlanRepository(),
      confirmations: new ConfirmationStore(300, config.publicBaseUrl),
      idempotency: new IdempotencyStore(300),
      timezones: new UserTimezoneStore(),
    },
  });
}

describe('Stage 5 Public Submission Assets & Domain Verification', () => {
  it('validates OPENAI_APPS_CHALLENGE_TOKEN safely without leaking malformed values', () => {
    const unset = makeConfig({ OPENAI_APPS_CHALLENGE_TOKEN: undefined });
    assert.equal(unset.openaiAppsChallengeToken, undefined);

    const empty = makeConfig({ OPENAI_APPS_CHALLENGE_TOKEN: '' });
    assert.equal(empty.openaiAppsChallengeToken, undefined);

    const valid = makeConfig({ OPENAI_APPS_CHALLENGE_TOKEN: 'oai_challenge-Token_123.45=' });
    assert.equal(valid.openaiAppsChallengeToken, 'oai_challenge-Token_123.45=');

    for (const badToken of [
      '   ',
      'token with spaces',
      'token\nwith-newline',
      'token\r\nwith-crlf',
      'token\twith-tab',
      'a'.repeat(513),
    ]) {
      assert.throws(
        () => makeConfig({ OPENAI_APPS_CHALLENGE_TOKEN: badToken }),
        (err: unknown) => {
          assert.ok(err instanceof EnvValidationError);
          assert.ok(err.message.includes('OPENAI_APPS_CHALLENGE_TOKEN'));
          if (badToken.trim().length > 0 && badToken.length < 100) {
            assert.ok(!err.message.includes(badToken));
          }
          return true;
        },
        `Expected malformed challenge token to be rejected`,
      );
    }
  });

  it('serves exact plain-text token at /.well-known/openai-apps-challenge without auth or logging and leaves OAuth discovery intact', async () => {
    const secretChallenge = 'portal-challenge-abc123_XYZ-789';
    const config = makeConfig({ OPENAI_APPS_CHALLENGE_TOKEN: secretChallenge });
    const app = buildTestApp(config);

    const logged: string[] = [];
    const origLog = console.log;
    const origWarn = console.warn;
    const origError = console.error;
    console.log = (...args: unknown[]) => logged.push(args.map(String).join(' '));
    console.warn = (...args: unknown[]) => logged.push(args.map(String).join(' '));
    console.error = (...args: unknown[]) => logged.push(args.map(String).join(' '));

    try {
      await withServer(app, async (baseUrl) => {
        const resp = await fetch(`${baseUrl}/.well-known/openai-apps-challenge`);
        assert.equal(resp.status, 200);
        assert.equal(resp.headers.get('content-type'), 'text/plain; charset=utf-8');
        assert.equal(resp.headers.get('cache-control'), 'no-store');
        assert.equal(resp.headers.get('x-content-type-options'), 'nosniff');
        const body = await resp.text();
        assert.equal(body, secretChallenge, 'Response must be exact token with no trailing newline');

        // Confirm OAuth discovery endpoints remain unaffected
        const authServer = await fetch(`${baseUrl}/.well-known/oauth-authorization-server`);
        assert.equal(authServer.status, 200);
        const protectedRoot = await fetch(`${baseUrl}/.well-known/oauth-protected-resource`);
        assert.equal(protectedRoot.status, 200);
        const protectedMcp = await fetch(`${baseUrl}/.well-known/oauth-protected-resource/mcp`);
        assert.equal(protectedMcp.status, 200);
      });
    } finally {
      console.log = origLog;
      console.warn = origWarn;
      console.error = origError;
    }

    assert.ok(
      logged.every((line) => !line.includes(secretChallenge)),
      'Challenge token must never be logged',
    );
  });

  it('fails safely with 404 when challenge token is unset or malformed at runtime', async () => {
    for (const token of [undefined, '', 'invalid token\nline2']) {
      const config = { ...makeConfig(), openaiAppsChallengeToken: token };
      const app = buildTestApp(config);
      await withServer(app, async (baseUrl) => {
        const resp = await fetch(`${baseUrl}/.well-known/openai-apps-challenge`);
        assert.equal(resp.status, 404);
        assert.equal(resp.headers.get('content-type'), 'text/plain; charset=utf-8');
        assert.equal(resp.headers.get('cache-control'), 'no-store');
        const text = await resp.text();
        assert.ok(!text.includes('OPENAI_APPS_CHALLENGE_TOKEN'));
        assert.ok(!text.includes('invalid token'));
      });
    }
  });

  it('serves /privacy, /terms, and /support with strict CSP, confirmed publisher info, zero unresolved placeholders, and zero secrets', async () => {
    const config = makeConfig({ PUBLIC_BASE_URL: 'https://myplan-mcp-server.sakooapps.ir' });
    const app = buildTestApp(config);
    const forbiddenPlaceholders = [
      'myplan-mcp.example.com',
      '[LEGAL_ENTITY_NAME]',
      '[PRIVACY_CONTACT_EMAIL]',
      '[SUPPORT_CONTACT_EMAIL]',
      '[JURISDICTION]',
      '[REGISTERED_ADDRESS]',
      '[EFFECTIVE_DATE]',
      '[PRODUCTION_BASE_URL]',
    ];

    await withServer(app, async (baseUrl) => {
      for (const route of ['/privacy', '/terms', '/support']) {
        const resp = await fetch(`${baseUrl}${route}`);
        assert.equal(resp.status, 200, `Expected ${route} to return 200`);
        assert.equal(resp.headers.get('content-type'), 'text/html; charset=utf-8');
        const csp = resp.headers.get('content-security-policy') ?? '';
        assert.ok(csp.includes("default-src 'none'"));
        assert.ok(csp.includes("frame-ancestors 'none'"));
        assert.ok(csp.includes("form-action 'none'"));
        assert.equal(resp.headers.get('x-content-type-options'), 'nosniff');

        const html = await resp.text();
        assert.ok(!html.includes(VERIFIED_FIREBASE_PROJECT_ID), `${route} leaked project ID`);
        assert.ok(!html.includes(VERIFIED_FIRESTORE_DATABASE_ID), `${route} leaked DB ID`);
        assert.ok(!html.includes('test-google-client-secret-placeholder'));
        assert.ok(!/<script\b/i.test(html), `${route} must not include scripts`);

        for (const placeholder of forbiddenPlaceholders) {
          assert.ok(
            !html.includes(placeholder),
            `${route} still contains placeholder ${placeholder}`,
          );
        }

        // Confirmed publisher details and live domain
        assert.ok(html.includes('Pooya Zarei'), `${route} missing publisher name`);
        assert.ok(html.includes('poorya2293@gmail.com'), `${route} missing support email`);
        assert.ok(html.includes('Iran'), `${route} missing jurisdiction`);
        assert.ok(html.includes('December 25, 2026'), `${route} missing effective date`);
        assert.ok(
          html.includes('https://myplan-mcp-server.sakooapps.ir'),
          `${route} missing production base URL`,
        );

        // No personal postal address published
        assert.ok(/postal address:.*not published/i.test(html), `${route} must note postal address is not published`);

        // Cross-links between legal/support pages exist
        assert.ok(html.includes('href="/privacy"'));
        assert.ok(html.includes('href="/terms"'));
        assert.ok(html.includes('href="/support"'));

        if (route === '/terms') {
          assert.ok(
            /not<\/strong>\s+been reviewed or approved by a lawyer/i.test(html),
            'Terms must explicitly state they have not been reviewed by a lawyer',
          );
        }
        if (route === '/privacy') {
          assert.ok(
            /has not yet been\s+reviewed by qualified legal counsel/i.test(html),
            'Privacy policy must explicitly note legal review is pending',
          );
        }
      }
    });
  });

  it('validates Agent Plugins 1.0 mcp.json, plugin.json, icons, review test cases, and README consistency', () => {
    const mcpRaw = fs.readFileSync(path.join(PROJECT_ROOT, 'mcp.json'), 'utf8');
    const pluginRaw = fs.readFileSync(path.join(PROJECT_ROOT, 'plugin.json'), 'utf8');
    const readme = fs.readFileSync(path.join(PROJECT_ROOT, 'README.md'), 'utf8');

    for (const [name, content] of [
      ['mcp.json', mcpRaw],
      ['plugin.json', pluginRaw],
    ] as const) {
      assert.ok(!content.includes(VERIFIED_FIREBASE_PROJECT_ID), `${name} leaked project ID`);
      assert.ok(!content.includes(VERIFIED_FIRESTORE_DATABASE_ID), `${name} leaked DB ID`);
      assert.ok(!content.includes('myplan-mcp.example.com'), `${name} still contains placeholder host`);
      assert.ok(!/\[LEGAL_ENTITY_NAME\]|\[SUPPORT_CONTACT_EMAIL\]|\[PRODUCTION_BASE_URL\]/.test(content), `${name} still contains bracketed placeholder`);
      assert.ok(!/client_secret|clientSecret|private_key|api_key|password/i.test(content), `${name} must not hold secrets`);
    }

    const mcp = JSON.parse(mcpRaw) as {
      $schema?: string;
      mcpServers?: Record<
        string,
        {
          type?: string;
          url?: string;
          extensions?: {
            'com.openai'?: {
              auth?: {
                type?: string;
                authorizationUrl?: string;
                tokenUrl?: string;
                registrationUrl?: string;
                resource?: string;
                baseScopes?: string[];
                defaultScopes?: string[];
                client?: { mode?: string };
              };
            };
          };
        }
      >;
    };
    assert.equal(mcp.$schema, 'https://agent-plugins.org/schemas/1.0.0/mcp.schema.json');
    const serverEntry = mcp.mcpServers?.['myplan'];
    assert.ok(serverEntry);
    assert.equal(serverEntry.type, 'streamable-http');
    const mcpUrl = new URL(serverEntry.url ?? '');
    assert.equal(mcpUrl.protocol, 'https:');
    assert.equal(mcpUrl.origin, 'https://myplan-mcp-server.sakooapps.ir');
    assert.equal(mcpUrl.pathname, '/mcp');
    assert.equal(mcpUrl.search, '');
    assert.equal(mcpUrl.hash, '');
    assert.equal(mcpUrl.username, '');

    const auth = serverEntry.extensions?.['com.openai']?.auth;
    assert.equal(auth?.type, 'mixed');
    assert.equal(auth?.authorizationUrl, 'https://myplan-mcp-server.sakooapps.ir/oauth/authorize');
    assert.equal(auth?.tokenUrl, 'https://myplan-mcp-server.sakooapps.ir/oauth/token');
    assert.equal(auth?.registrationUrl, 'https://myplan-mcp-server.sakooapps.ir/oauth/register');
    assert.equal(auth?.resource, 'https://myplan-mcp-server.sakooapps.ir/mcp');
    assert.deepEqual(auth?.baseScopes, ['openid', 'email']);
    assert.deepEqual(auth?.defaultScopes, ['myplan:read', 'myplan:write']);
    assert.equal(auth?.client?.mode, 'dcr');

    const plugin = JSON.parse(pluginRaw) as {
      $schema?: string;
      name?: string;
      version?: string;
      description?: string;
      author?: { name?: string; email?: string; url?: string };
      extensions?: {
        'com.openai'?: {
          interface?: {
            displayName?: string;
            shortDescription?: string;
            developerName?: string;
            websiteURL?: string;
            privacyPolicyURL?: string;
            termsOfServiceURL?: string;
            supportURL?: string;
            logo?: string;
            logoDark?: string;
            composerIcon?: string;
            composerIconDark?: string;
          };
          review?: {
            demo_recording_url?: string;
            test_cases?: {
              positive?: Array<{
                description?: string;
                user_prompt?: string;
                tools_triggered?: string;
                expected_output?: string;
              }>;
              negative?: Array<{
                description?: string;
                user_prompt?: string;
                expected_output?: string;
              }>;
            };
            negative_test_cases?: unknown;
          };
        };
      };
    };
    assert.equal(plugin.$schema, 'https://agent-plugins.org/schemas/1.0.0/plugin.schema.json');
    assert.equal('extensions.com.openai' in plugin, false);
    assert.equal(plugin.name, 'myplan');
    assert.equal(typeof plugin.version, 'string');
    assert.ok((plugin.description ?? '').length > 0 && (plugin.description ?? '').length <= 30);
    assert.equal(plugin.author?.name, 'Pooya Zarei');
    assert.equal(plugin.author?.email, 'poorya2293@gmail.com');
    assert.equal(plugin.author?.url, 'https://myplan-mcp-server.sakooapps.ir');

    const ext = plugin.extensions?.['com.openai'];
    const iface = ext?.interface;
    assert.equal(iface?.displayName, 'MyPlan');
    assert.equal(iface?.developerName, 'Pooya Zarei');
    assert.equal(iface?.websiteURL, 'https://myplan-mcp-server.sakooapps.ir');
    assert.equal(iface?.privacyPolicyURL, 'https://myplan-mcp-server.sakooapps.ir/privacy');
    assert.equal(iface?.termsOfServiceURL, 'https://myplan-mcp-server.sakooapps.ir/terms');
    assert.equal(iface?.supportURL, 'https://myplan-mcp-server.sakooapps.ir/support');
    const iconPaths = [iface?.logo, iface?.logoDark, iface?.composerIcon, iface?.composerIconDark];
    assert.equal(new Set(iconPaths).size, 4, 'All 4 icon fields must reference distinct asset files');
    for (const iconPath of iconPaths) {
      assert.ok(iconPath?.startsWith('./assets/'));
      const fullPath = path.join(PROJECT_ROOT, iconPath.slice(2));
      assert.ok(fs.existsSync(fullPath), `Missing icon file: ${iconPath}`);
    }

    assert.equal(ext?.review?.demo_recording_url, undefined, 'demo_recording_url must not be a placeholder');
    assert.equal('negative_test_cases' in (ext?.review ?? {}), false);
    const pos = ext?.review?.test_cases?.positive ?? [];
    const neg = ext?.review?.test_cases?.negative ?? [];
    assert.equal(pos.length, 5);
    assert.equal(neg.length, 3);
    const toolNames = Object.keys(TOOL_PERMISSION_RULES);
    assert.equal(toolNames.length, 12);
    for (const tc of pos) {
      assert.ok(tc.description && tc.user_prompt && tc.tools_triggered && tc.expected_output);
      for (const name of tc.tools_triggered.split(',').map((s) => s.trim())) {
        assert.ok(toolNames.includes(name), `Unknown tool in review test case: ${name}`);
      }
    }
    for (const tc of neg) {
      assert.ok(tc.description && tc.user_prompt && tc.expected_output);
    }

    // Confirm all 12 registered tools and Stage 5/6 endpoints appear in README.md
    for (const toolName of toolNames) {
      assert.ok(readme.includes(`\`${toolName}\``), `README.md missing tool ${toolName}`);
    }
    assert.ok(readme.includes('/.well-known/openai-apps-challenge'));
    assert.ok(readme.includes('/.well-known/openid-configuration'));
    assert.ok(readme.includes('/oauth/userinfo'));
    assert.ok(readme.includes('/privacy'));
    assert.ok(readme.includes('/terms'));
    assert.ok(readme.includes('/support'));
    assert.ok(readme.includes('mcp.json'));
    assert.ok(readme.includes('plugin.json'));
    assert.ok(readme.includes('npm run package:submission'));
  });

  it('builds a valid 9-file allowlist-only submission ZIP with 4 distinct transparent PNG icons and zero secrets or internal files', () => {
    execFileSync('node', ['scripts/generate-icons.mjs'], {
      cwd: PROJECT_ROOT,
      stdio: 'pipe',
    });
    execFileSync('node', ['scripts/package-submission.mjs'], {
      cwd: PROJECT_ROOT,
      stdio: 'pipe',
    });

    const zipPath = path.join(PROJECT_ROOT, 'release', 'myplan-mcp-submission.zip');
    assert.ok(fs.existsSync(zipPath), 'Submission ZIP was not generated');

    // Verify archive integrity via unzip -t
    execFileSync('unzip', ['-t', zipPath], { stdio: 'pipe' });

    // List exact archive entries and verify PNG dimensions/transparency + text hygiene
    const listing = execFileSync(
      'python3',
      [
        '-c',
        `import hashlib, json, struct, zipfile, sys
with zipfile.ZipFile(sys.argv[1], 'r') as zf:
    names = sorted(zf.namelist())
    texts = {}
    pngs = {}
    for n in names:
        raw = zf.read(n)
        if n.endswith('.png'):
            w, h, bd, ct = struct.unpack('>IIBB', raw[16:26])
            pngs[n] = {'width': w, 'height': h, 'bitDepth': bd, 'colorType': ct, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
        else:
            texts[n] = raw.decode('utf-8')
    print(json.dumps({'names': names, 'bad': zf.testzip(), 'texts': texts, 'pngs': pngs}))`,
        zipPath,
      ],
      { encoding: 'utf8' },
    );
    const parsed = JSON.parse(listing) as {
      names: string[];
      bad: string | null;
      texts: Record<string, string>;
      pngs: Record<
        string,
        { width: number; height: number; bitDepth: number; colorType: number; bytes: number; sha256: string }
      >;
    };

    assert.equal(parsed.bad, null);
    assert.deepEqual(parsed.names, [
      'assets/composer-dark.png',
      'assets/composer-light.png',
      'assets/logo-dark.png',
      'assets/logo-light.png',
      'mcp.json',
      'plugin.json',
      'public/privacy.html',
      'public/support.html',
      'public/terms.html',
    ]);

    const expectedSizes: Record<string, number> = {
      'assets/logo-light.png': 500,
      'assets/logo-dark.png': 500,
      'assets/composer-light.png': 256,
      'assets/composer-dark.png': 256,
    };
    const seenHashes = new Set<string>();
    for (const [iconName, meta] of Object.entries(parsed.pngs)) {
      assert.equal(meta.width, expectedSizes[iconName], `${iconName} width`);
      assert.equal(meta.height, expectedSizes[iconName], `${iconName} height`);
      assert.equal(meta.bitDepth, 8, `${iconName} bitDepth`);
      assert.equal(meta.colorType, 6, `${iconName} must be RGBA transparent`);
      assert.ok(meta.bytes < 5 * 1024 * 1024, `${iconName} must be under 5 MiB`);
      assert.ok(!seenHashes.has(meta.sha256), `${iconName} bytes must be distinct`);
      seenHashes.add(meta.sha256);
    }

    for (const [entry, text] of Object.entries(parsed.texts)) {
      assert.ok(!text.includes(VERIFIED_FIREBASE_PROJECT_ID), `${entry} leaked project ID`);
      assert.ok(!text.includes(VERIFIED_FIRESTORE_DATABASE_ID), `${entry} leaked DB ID`);
      assert.ok(!text.includes('myplan-mcp.example.com'), `${entry} contains placeholder domain`);
      assert.ok(!/\[(LEGAL_ENTITY_NAME|SUPPORT_CONTACT_EMAIL|PRIVACY_CONTACT_EMAIL|PRODUCTION_BASE_URL|EFFECTIVE_DATE|REGISTERED_ADDRESS|JURISDICTION)\]/.test(text), `${entry} contains unresolved placeholder`);
      assert.ok(!/BEGIN [A-Z ]*PRIVATE KEY/.test(text), `${entry} leaked private key`);
    }
  });

  it('rejects placeholder domains, bracketed placeholders, origin mismatches, non-mixed auth, and missing legal pages in package-submission.mjs', async () => {
    const packagerPath = new URL('../scripts/package-submission.mjs', import.meta.url).href;
    const { SUBMISSION_ALLOWLIST, validateSubmissionEntries } = (await import(
      packagerPath
    )) as {
      SUBMISSION_ALLOWLIST: string[];
      validateSubmissionEntries: (byPath: Map<string, Buffer>) => { warnings: string[] };
    };

    const loadBase = () => {
      const map = new Map<string, Buffer>();
      for (const rel of SUBMISSION_ALLOWLIST) {
        map.set(rel, fs.readFileSync(path.join(PROJECT_ROOT, rel)));
      }
      return map;
    };

    // Valid baseline passes and emits legal-review warnings for omitted postal address / counsel review
    const baseline = validateSubmissionEntries(loadBase());
    assert.ok(baseline.warnings.length >= 2);
    assert.ok(baseline.warnings.some((w) => /postal\/mailing address/i.test(w)));

    // 1. Placeholder domain in mcp.json rejected
    const badDomain = loadBase();
    badDomain.set(
      'mcp.json',
      Buffer.from(badDomain.get('mcp.json')!.toString('utf8').replaceAll('myplan-mcp-server.sakooapps.ir', 'myplan-mcp.example.com')),
    );
    assert.throws(() => validateSubmissionEntries(badDomain), /example\.com|placeholder/i);

    // 2. Bracketed placeholder in public/privacy.html rejected
    const badPlaceholder = loadBase();
    badPlaceholder.set(
      'public/privacy.html',
      Buffer.from(badPlaceholder.get('public/privacy.html')!.toString('utf8') + '<p>[LEGAL_ENTITY_NAME]</p>'),
    );
    assert.throws(() => validateSubmissionEntries(badPlaceholder), /\[LEGAL_ENTITY_NAME\]/);

    // 3. Domain mismatch between plugin.json and mcp.json rejected
    const badOrigin = loadBase();
    badOrigin.set(
      'plugin.json',
      Buffer.from(
        badOrigin
          .get('plugin.json')!
          .toString('utf8')
          .replace('"privacyPolicyURL": "https://myplan-mcp-server.sakooapps.ir/privacy"', '"privacyPolicyURL": "https://other.sakooapps.ir/privacy"'),
      ),
    );
    assert.throws(() => validateSubmissionEntries(badOrigin), /origin/i);

    // 4. Stale auth.type = "oauth" rejected
    const badAuth = loadBase();
    badAuth.set(
      'mcp.json',
      Buffer.from(badAuth.get('mcp.json')!.toString('utf8').replace('"type": "mixed"', '"type": "oauth"')),
    );
    assert.throws(() => validateSubmissionEntries(badAuth), /mixed/);

    // 5. Missing legal page rejected
    const missingLegal = loadBase();
    missingLegal.delete('public/terms.html');
    assert.throws(() => validateSubmissionEntries(missingLegal), /public\/terms\.html/);
  });
});
