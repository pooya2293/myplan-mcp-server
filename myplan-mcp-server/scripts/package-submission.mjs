import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(SCRIPT_DIR, '..');
const OUTPUT_DIR = path.join(PROJECT_ROOT, 'release');
const OUTPUT_ZIP = path.join(OUTPUT_DIR, 'myplan-mcp-submission.zip');

/**
 * Strict allowlist of public submission artifacts included in the distributable ZIP.
 * Server source code, compiled dist/, tests, docs containing internal IDs, .env files,
 * credentials, and local development artifacts are intentionally NEVER packaged.
 */
export const SUBMISSION_ALLOWLIST = [
  'mcp.json',
  'plugin.json',
  'assets/logo-light.png',
  'assets/logo-dark.png',
  'assets/composer-light.png',
  'assets/composer-dark.png',
  'public/privacy.html',
  'public/terms.html',
  'public/support.html',
];

const FORBIDDEN_PATH_PATTERNS = [
  /(^|\/)\.env($|\.)/i,
  /service-account/i,
  /firebase-adminsdk/i,
  /\.pem$/i,
  /\.key$/i,
  /\.log$/i,
  /(^|\/)node_modules(\/|$)/i,
  /(^|\/)dist(\/|$)/i,
  /(^|\/)tests(\/|$)/i,
  /(^|\/)src(\/|$)/i,
  /\.sqlite$/i,
  /\.db$/i,
  /Dockerfile$/i,
  /README\.md$/i,
  /SCHEMA_AUDIT\.md$/i,
];

const FORBIDDEN_CONTENT_PATTERNS = [
  { label: 'internal Firebase project ID', pattern: /gen-lang-client-0244131360/i },
  {
    label: 'internal Firestore database ID',
    pattern: /ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307/i,
  },
  { label: 'private key block', pattern: /BEGIN [A-Z ]*PRIVATE KEY/ },
  { label: 'Google API key pattern', pattern: /AIza[0-9A-Za-z_-]{20,}/ },
  { label: 'Google OAuth client secret pattern', pattern: /GOCSPX-[0-9A-Za-z_-]{10,}/ },
  { label: 'embedded client_secret field', pattern: /"client_secret"\s*:/i },
];

const PLACEHOLDER_TOKEN_PATTERN =
  /\[(LEGAL_ENTITY_NAME|SUPPORT_CONTACT_EMAIL|PRIVACY_CONTACT_EMAIL|PRODUCTION_BASE_URL|EFFECTIVE_DATE|REGISTERED_ADDRESS|JURISDICTION|YOUR_[A-Z0-9_]+|INSERT[^\]]*|TODO[^\]]*|PLACEHOLDER[^\]]*)\]/gi;

const PLACEHOLDER_URL_PATTERN =
  /https?:\/\/[^\s"'<>]*(?:example\.(?:com|org|net)|\.example|\.invalid|\.test)\b/gi;

const PLACEHOLDER_MARKER_WORD_PATTERN = /\b(TODO|PLACEHOLDER)\b/i;

const REQUIRED_LEGAL_PAGES = [
  { file: 'public/privacy.html', route: '/privacy', label: 'Privacy Policy' },
  { file: 'public/terms.html', route: '/terms', label: 'Terms of Service' },
  { file: 'public/support.html', route: '/support', label: 'Support' },
];

const PNG_SIGNATURE = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let j = 0; j < 8; j += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buffer) {
  let crc = 0xffffffff;
  for (let i = 0; i < buffer.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ buffer[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function validatePngIcon(relPath, buffer, errors) {
  if (buffer.length > 5 * 1024 * 1024) {
    errors.push(`Icon ${relPath} exceeds 5 MiB limit (${buffer.length} bytes).`);
    return;
  }
  if (buffer.length < 33 || !buffer.subarray(0, 8).equals(PNG_SIGNATURE)) {
    errors.push(`Icon ${relPath} is not a valid PNG file.`);
    return;
  }
  const chunkType = buffer.subarray(12, 16).toString('ascii');
  if (chunkType !== 'IHDR') {
    errors.push(`Icon ${relPath} is missing PNG IHDR header.`);
    return;
  }
  const width = buffer.readUInt32BE(16);
  const height = buffer.readUInt32BE(20);
  const bitDepth = buffer[24];
  const colorType = buffer[25];
  if (width !== height || width < 48) {
    errors.push(`Icon ${relPath} must be square and at least 48x48 (got ${width}x${height}).`);
  }
  if (bitDepth !== 8 || colorType !== 6) {
    errors.push(
      `Icon ${relPath} must use 8-bit RGBA transparency (bitDepth=${bitDepth}, colorType=${colorType}).`,
    );
  }
}

function isPlaceholderHostname(hostname) {
  const host = hostname.toLowerCase();
  return (
    host === 'example.com' ||
    host.endsWith('.example.com') ||
    host === 'example.org' ||
    host.endsWith('.example.org') ||
    host === 'example.net' ||
    host.endsWith('.example.net') ||
    host.endsWith('.example') ||
    host.endsWith('.invalid') ||
    host.endsWith('.test') ||
    host === 'localhost' ||
    host === '127.0.0.1' ||
    host === '::1' ||
    host === '[::1]'
  );
}

function parseCleanHttpsUrl(label, value, errors) {
  let parsed;
  try {
    parsed = new URL(String(value));
  } catch {
    errors.push(`Invalid URL for ${label}: ${String(value)}`);
    return null;
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.search || parsed.hash) {
    errors.push(`${label} must be a clean HTTPS URL with no credentials, query, or fragment.`);
    return null;
  }
  if (isPlaceholderHostname(parsed.hostname)) {
    errors.push(`${label} must not use a placeholder or loopback domain (${parsed.hostname}).`);
    return null;
  }
  return parsed;
}

function scanTextForPlaceholders(relPath, text, errors) {
  const tokenMatches = text.match(PLACEHOLDER_TOKEN_PATTERN);
  if (tokenMatches) {
    const unique = Array.from(new Set(tokenMatches));
    errors.push(`${relPath} contains unresolved placeholder(s): ${unique.join(', ')}.`);
  }
  const urlMatches = text.match(PLACEHOLDER_URL_PATTERN);
  if (urlMatches) {
    const unique = Array.from(new Set(urlMatches));
    errors.push(`${relPath} contains placeholder URL(s): ${unique.join(', ')}.`);
  }
  if (relPath.endsWith('.html') && PLACEHOLDER_MARKER_WORD_PATTERN.test(text)) {
    errors.push(`${relPath} contains a TODO or PLACEHOLDER marker.`);
  }
}

export function validateSubmissionEntries(byPath) {
  const errors = [];
  const warnings = [];

  for (const relPath of ['mcp.json', 'plugin.json', ...REQUIRED_LEGAL_PAGES.map((p) => p.file)]) {
    if (!byPath.has(relPath)) {
      errors.push(`Required submission file is missing: ${relPath}`);
    }
  }

  for (const [relPath, content] of byPath.entries()) {
    for (const rule of FORBIDDEN_PATH_PATTERNS) {
      if (rule.test(relPath)) {
        errors.push(`Refusing to package forbidden file path: ${relPath}`);
      }
    }
    if (relPath.endsWith('.png')) {
      validatePngIcon(relPath, content, errors);
    } else {
      const text = content.toString('utf8');
      for (const check of FORBIDDEN_CONTENT_PATTERNS) {
        if (check.pattern.test(text)) {
          errors.push(`Refusing to package ${relPath}: detected ${check.label}.`);
        }
      }
      scanTextForPlaceholders(relPath, text, errors);
    }
  }

  let mcpOrigin = null;
  if (byPath.has('mcp.json')) {
    let mcp;
    try {
      mcp = JSON.parse(byPath.get('mcp.json').toString('utf8'));
    } catch {
      errors.push('mcp.json is not valid JSON.');
    }

    if (mcp) {
      if (mcp.$schema !== 'https://agent-plugins.org/schemas/1.0.0/mcp.schema.json') {
        errors.push('mcp.json must reference Agent Plugins 1.0.0 mcp.schema.json.');
      }
      const myplanServer = mcp.mcpServers?.myplan;
      if (!myplanServer || myplanServer.type !== 'streamable-http') {
        errors.push('mcp.json mcpServers.myplan must declare type "streamable-http".');
      } else {
        const mcpUrl = parseCleanHttpsUrl('mcp.json url', myplanServer.url, errors);
        if (mcpUrl) {
          mcpOrigin = mcpUrl.origin;
          if (mcpUrl.pathname !== '/mcp') {
            errors.push(`mcp.json mcpServers.myplan.url must have path "/mcp" (got "${mcpUrl.pathname}").`);
          }
        }
        const auth = myplanServer.extensions?.['com.openai']?.auth;
        if (!auth || auth.type !== 'mixed') {
          errors.push('mcp.json must configure extensions.com.openai.auth.type = "mixed".');
        } else {
          const expectedEndpoints = [
            { field: 'authorizationUrl', path: '/oauth/authorize' },
            { field: 'tokenUrl', path: '/oauth/token' },
            { field: 'registrationUrl', path: '/oauth/register' },
            { field: 'resource', path: '/mcp' },
          ];
          for (const spec of expectedEndpoints) {
            const parsed = parseCleanHttpsUrl(`mcp.json auth.${spec.field}`, auth[spec.field], errors);
            if (parsed) {
              if (parsed.pathname !== spec.path) {
                errors.push(
                  `mcp.json auth.${spec.field} must use path "${spec.path}" (got "${parsed.pathname}").`,
                );
              }
              if (mcpOrigin && parsed.origin !== mcpOrigin) {
                errors.push(
                  `mcp.json auth.${spec.field} origin (${parsed.origin}) does not match mcp.json url origin (${mcpOrigin}).`,
                );
              }
            }
          }
          if (auth.resource && myplanServer.url && auth.resource !== myplanServer.url) {
            errors.push('mcp.json auth.resource must exactly match mcpServers.myplan.url.');
          }
          if (auth.client?.mode !== 'dcr') {
            errors.push('mcp.json auth.client.mode must match server DCR implementation ("dcr").');
          }
          if ('clientSecret' in (auth.client ?? {}) || 'client_secret' in (auth.client ?? {})) {
            errors.push('mcp.json must never include a client secret.');
          }
        }
      }
    }
  }

  if (byPath.has('plugin.json')) {
    let plugin;
    try {
      plugin = JSON.parse(byPath.get('plugin.json').toString('utf8'));
    } catch {
      errors.push('plugin.json is not valid JSON.');
    }

    if (plugin) {
      if (plugin.$schema !== 'https://agent-plugins.org/schemas/1.0.0/plugin.schema.json') {
        errors.push('plugin.json must reference Agent Plugins 1.0.0 plugin.schema.json.');
      }
      if ('extensions.com.openai' in plugin) {
        errors.push('plugin.json must nest extensions["com.openai"] instead of using a dotted root key.');
      }
      if (!plugin.author?.name || !plugin.author?.email) {
        errors.push('plugin.json author.name and author.email are required.');
      } else if (
        PLACEHOLDER_MARKER_WORD_PATTERN.test(plugin.author.name) ||
        PLACEHOLDER_MARKER_WORD_PATTERN.test(plugin.author.email)
      ) {
        errors.push('plugin.json author fields must not contain TODO or PLACEHOLDER markers.');
      }
      if (plugin.author?.url) {
        const authorUrl = parseCleanHttpsUrl('plugin.json author.url', plugin.author.url, errors);
        if (authorUrl && mcpOrigin && authorUrl.origin !== mcpOrigin) {
          errors.push(
            `plugin.json author.url origin (${authorUrl.origin}) does not match mcp.json origin (${mcpOrigin}).`,
          );
        }
      }

      const openaiExt = plugin.extensions?.['com.openai'];
      const iface = openaiExt?.interface;
      if (!iface) {
        errors.push('plugin.json is missing extensions.com.openai.interface.');
      } else {
        if (!iface.displayName || iface.displayName.length > 30) {
          errors.push('plugin.json interface.displayName must be 1..30 characters.');
        }
        if (!iface.shortDescription || iface.shortDescription.length > 30) {
          errors.push('plugin.json interface.shortDescription must be 1..30 characters.');
        }
        if (!iface.developerName || PLACEHOLDER_MARKER_WORD_PATTERN.test(iface.developerName)) {
          errors.push('plugin.json interface.developerName must be populated without placeholders.');
        }
        const expectedPluginUrls = [
          { field: 'websiteURL', path: '/' },
          { field: 'privacyPolicyURL', path: '/privacy' },
          { field: 'termsOfServiceURL', path: '/terms' },
          { field: 'supportURL', path: '/support' },
        ];
        for (const spec of expectedPluginUrls) {
          const parsed = parseCleanHttpsUrl(`plugin.json interface.${spec.field}`, iface[spec.field], errors);
          if (parsed) {
            if (mcpOrigin && parsed.origin !== mcpOrigin) {
              errors.push(
                `plugin.json interface.${spec.field} origin (${parsed.origin}) does not match mcp.json origin (${mcpOrigin}).`,
              );
            }
            if (parsed.pathname !== spec.path) {
              errors.push(
                `plugin.json interface.${spec.field} must use path "${spec.path}" (got "${parsed.pathname}").`,
              );
            }
          }
        }
        const referencedIcons = new Set();
        for (const iconField of ['logo', 'logoDark', 'composerIcon', 'composerIconDark']) {
          const ref = iface[iconField];
          if (typeof ref !== 'string' || !ref.startsWith('./')) {
            errors.push(`plugin.json interface.${iconField} must be a relative ./ path.`);
            continue;
          }
          const normalized = ref.slice(2);
          if (!byPath.has(normalized)) {
            errors.push(`plugin.json references missing packaged asset: ${ref}`);
          }
          if (referencedIcons.has(normalized)) {
            errors.push(`plugin.json interface.${iconField} must point to a distinct icon file (${ref} is reused).`);
          }
          referencedIcons.add(normalized);
        }
      }

      const review = openaiExt?.review;
      if ('negative_test_cases' in (review ?? {})) {
        errors.push('plugin.json review must use test_cases.negative instead of legacy review.negative_test_cases.');
      }
      const positive = review?.test_cases?.positive;
      const negative = review?.test_cases?.negative;
      if (!Array.isArray(positive) || positive.length !== 5) {
        errors.push('plugin.json review.test_cases.positive must contain exactly 5 positive test cases.');
      } else {
        for (const tc of positive) {
          if (!tc?.user_prompt || !tc?.tools_triggered || !tc?.expected_output) {
            errors.push('Each positive test case must include user_prompt, tools_triggered, and expected_output.');
          }
        }
      }
      if (!Array.isArray(negative) || negative.length !== 3) {
        errors.push('plugin.json review.test_cases.negative must contain exactly 3 negative test cases.');
      } else {
        for (const tc of negative) {
          if (!tc?.description || !tc?.user_prompt || !tc?.expected_output) {
            errors.push('Each negative test case must include description, user_prompt, and expected_output.');
          }
        }
      }
      if (review?.demo_recording_url !== undefined) {
        parseCleanHttpsUrl('plugin.json review.demo_recording_url', review.demo_recording_url, errors);
      }
    }
  }

  for (const page of REQUIRED_LEGAL_PAGES) {
    if (!byPath.has(page.file)) continue;
    const html = byPath.get(page.file).toString('utf8');
    if (html.trim().length < 200 || !/<html\b/i.test(html) || !/<title\b/i.test(html)) {
      errors.push(`${page.file} (${page.label}) appears empty or incomplete.`);
    }
    if (mcpOrigin && !html.includes(mcpOrigin)) {
      errors.push(`${page.file} (${page.label}) does not reference the production origin ${mcpOrigin}.`);
    }
    if (/postal address:\s*(?:<\/strong>\s*)?not published/i.test(html)) {
      warnings.push(
        `${page.file}: Legal review required — no postal/mailing address is published (confirm whether applicable law or platform policy requires one for an individual developer).`,
      );
    }
    if (/has not yet been\s+reviewed by qualified legal counsel|have <strong>not<\/strong>\s+been reviewed or approved by a lawyer/i.test(html)) {
      warnings.push(
        `${page.file}: Legal review required — document explicitly states it has not yet been reviewed by qualified legal counsel.`,
      );
    }
  }

  if (errors.length > 0) {
    throw new Error(`Submission package validation failed (${errors.length} issue(s)):\n- ${errors.join('\n- ')}`);
  }

  return { warnings };
}

/**
 * Dependency-free standard ZIP archive builder (DEFLATE, method 8).
 * Produces archives compatible with `unzip`, Python `zipfile`, and portal validators.
 */
function buildZip(entries) {
  const localChunks = [];
  const centralChunks = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.archivePath, 'utf8');
    const uncompressed = entry.content;
    const compressed = zlib.deflateRawSync(uncompressed, { level: 9 });
    const checksum = crc32(uncompressed);

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0x0800, 6);
    localHeader.writeUInt16LE(8, 8);
    localHeader.writeUInt16LE(0, 10);
    localHeader.writeUInt16LE(0x5421, 12);
    localHeader.writeUInt32LE(checksum, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(uncompressed.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localChunks.push(localHeader, nameBuf, compressed);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0x0800, 8);
    centralHeader.writeUInt16LE(8, 10);
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0x5421, 14);
    centralHeader.writeUInt32LE(checksum, 16);
    centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(uncompressed.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(offset, 42);

    centralChunks.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + compressed.length;
  }

  const centralDirBuffer = Buffer.concat(centralChunks);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDirBuffer.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localChunks, centralDirBuffer, eocd]);
}

function validateAndLoadEntries() {
  const entries = [];
  const byPath = new Map();
  const missing = [];

  for (const relPath of SUBMISSION_ALLOWLIST) {
    const absPath = path.join(PROJECT_ROOT, relPath);
    if (!fs.existsSync(absPath)) {
      missing.push(relPath);
      continue;
    }
    const content = fs.readFileSync(absPath);
    entries.push({ archivePath: relPath, content });
    byPath.set(relPath, content);
  }

  if (missing.length > 0) {
    throw new Error(`Required submission artifact(s) missing:\n- ${missing.join('\n- ')}`);
  }

  const { warnings } = validateSubmissionEntries(byPath);
  return { entries, warnings };
}

export function createSubmissionPackage() {
  const { entries, warnings } = validateAndLoadEntries();
  fs.mkdirSync(OUTPUT_DIR, { recursive: true });
  const zipBuffer = buildZip(entries);
  fs.writeFileSync(OUTPUT_ZIP, zipBuffer);
  return {
    outputPath: OUTPUT_ZIP,
    sizeBytes: zipBuffer.length,
    files: entries.map((e) => ({ path: e.archivePath, bytes: e.content.length })),
    warnings,
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const result = createSubmissionPackage();
  console.log(
    `Created submission package: ${path.relative(PROJECT_ROOT, result.outputPath)} (${result.sizeBytes} bytes, ${result.files.length} files)`,
  );
  for (const file of result.files) {
    console.log(`  - ${file.path} (${file.bytes} bytes)`);
  }
  if (result.warnings.length > 0) {
    console.log('Legal review warnings:');
    for (const warning of result.warnings) {
      console.log(`  [LEGAL REVIEW] ${warning}`);
    }
  }
}
