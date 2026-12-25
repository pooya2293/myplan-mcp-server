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
  { label: 'developer personal email', pattern: /poorya2293@gmail\.com/i },
  { label: 'embedded client_secret field', pattern: /"client_secret"\s*:/i },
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

function validatePngIcon(relPath, buffer) {
  if (buffer.length > 5 * 1024 * 1024) {
    throw new Error(`Icon ${relPath} exceeds 5 MiB limit (${buffer.length} bytes).`);
  }
  if (buffer.length < 33 || !buffer.subarray(0, 8).equals(PNG_SIGNATURE)) {
    throw new Error(`Icon ${relPath} is not a valid PNG file.`);
  }
  const chunkType = buffer.subarray(12, 16).toString('ascii');
  if (chunkType !== 'IHDR') {
    throw new Error(`Icon ${relPath} is missing PNG IHDR header.`);
  }
  const width = buffer.readUInt32BE(16);
  const height = buffer.readUInt32BE(20);
  const bitDepth = buffer[24];
  const colorType = buffer[25];
  if (width !== height || width < 48) {
    throw new Error(`Icon ${relPath} must be square and at least 48x48 (got ${width}x${height}).`);
  }
  if (bitDepth !== 8 || colorType !== 6) {
    throw new Error(
      `Icon ${relPath} must use 8-bit RGBA transparency (bitDepth=${bitDepth}, colorType=${colorType}).`,
    );
  }
}

function validateHttpsUrl(label, value) {
  let parsed;
  try {
    parsed = new URL(String(value));
  } catch {
    throw new Error(`Invalid URL for ${label}.`);
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error(`${label} must be a clean HTTPS URL with no credentials, query, or fragment.`);
  }
}

function validateManifests(byPath) {
  const mcp = JSON.parse(byPath.get('mcp.json').toString('utf8'));
  if (mcp.$schema !== 'https://agent-plugins.org/schemas/1.0.0/mcp.schema.json') {
    throw new Error('mcp.json must reference Agent Plugins 1.0.0 mcp.schema.json.');
  }
  const myplanServer = mcp.mcpServers?.myplan;
  if (!myplanServer || myplanServer.type !== 'streamable-http') {
    throw new Error('mcp.json mcpServers.myplan must declare type "streamable-http".');
  }
  validateHttpsUrl('mcp.json url', myplanServer.url);
  if (!String(myplanServer.url).endsWith('/mcp')) {
    throw new Error('mcp.json mcpServers.myplan.url must end with /mcp.');
  }
  const auth = myplanServer.extensions?.['com.openai']?.auth;
  if (!auth || auth.type !== 'oauth') {
    throw new Error('mcp.json must configure extensions.com.openai.auth.type = "oauth".');
  }
  validateHttpsUrl('auth.authorizationUrl', auth.authorizationUrl);
  validateHttpsUrl('auth.tokenUrl', auth.tokenUrl);
  validateHttpsUrl('auth.registrationUrl', auth.registrationUrl);
  validateHttpsUrl('auth.resource', auth.resource);
  if (auth.client?.mode !== 'dcr') {
    throw new Error('mcp.json auth.client.mode must match server DCR implementation ("dcr").');
  }
  if ('clientSecret' in (auth.client ?? {}) || 'client_secret' in (auth.client ?? {})) {
    throw new Error('mcp.json must never include a client secret.');
  }

  const plugin = JSON.parse(byPath.get('plugin.json').toString('utf8'));
  if (plugin.$schema !== 'https://agent-plugins.org/schemas/1.0.0/plugin.schema.json') {
    throw new Error('plugin.json must reference Agent Plugins 1.0.0 plugin.schema.json.');
  }
  if ('extensions.com.openai' in plugin) {
    throw new Error('plugin.json must nest extensions["com.openai"] instead of using a dotted root key.');
  }
  const openaiExt = plugin.extensions?.['com.openai'];
  const iface = openaiExt?.interface;
  if (!iface) {
    throw new Error('plugin.json is missing extensions.com.openai.interface.');
  }
  if (!iface.displayName || iface.displayName.length > 30) {
    throw new Error('plugin.json interface.displayName must be 1..30 characters.');
  }
  if (!iface.shortDescription || iface.shortDescription.length > 30) {
    throw new Error('plugin.json interface.shortDescription must be 1..30 characters.');
  }
  for (const field of ['websiteURL', 'privacyPolicyURL', 'termsOfServiceURL', 'supportURL']) {
    validateHttpsUrl(`plugin.json interface.${field}`, iface[field]);
  }
  const referencedIcons = new Set();
  for (const iconField of ['logo', 'logoDark', 'composerIcon', 'composerIconDark']) {
    const ref = iface[iconField];
    if (typeof ref !== 'string' || !ref.startsWith('./')) {
      throw new Error(`plugin.json interface.${iconField} must be a relative ./ path.`);
    }
    const normalized = ref.slice(2);
    if (!byPath.has(normalized)) {
      throw new Error(`plugin.json references missing packaged asset: ${ref}`);
    }
    if (referencedIcons.has(normalized)) {
      throw new Error(`plugin.json interface.${iconField} must point to a distinct icon file (${ref} is reused).`);
    }
    referencedIcons.add(normalized);
  }
  const review = openaiExt?.review;
  if ('negative_test_cases' in (review ?? {})) {
    throw new Error('plugin.json review must use test_cases.negative instead of legacy review.negative_test_cases.');
  }
  const positive = review?.test_cases?.positive;
  const negative = review?.test_cases?.negative;
  if (!Array.isArray(positive) || positive.length !== 5) {
    throw new Error('plugin.json review.test_cases.positive must contain exactly 5 positive test cases.');
  }
  for (const tc of positive) {
    if (!tc?.user_prompt || !tc?.tools_triggered || !tc?.expected_output) {
      throw new Error('Each positive test case must include user_prompt, tools_triggered, and expected_output.');
    }
  }
  if (!Array.isArray(negative) || negative.length !== 3) {
    throw new Error('plugin.json review.test_cases.negative must contain exactly 3 negative test cases.');
  }
  for (const tc of negative) {
    if (!tc?.description || !tc?.user_prompt || !tc?.expected_output) {
      throw new Error('Each negative test case must include description, user_prompt, and expected_output.');
    }
  }
  if (review?.demo_recording_url !== undefined) {
    validateHttpsUrl('plugin.json review.demo_recording_url', review.demo_recording_url);
    const demoHost = new URL(review.demo_recording_url).hostname.toLowerCase();
    if (demoHost === 'example.com' || demoHost.endsWith('.example.com')) {
      throw new Error('plugin.json review.demo_recording_url must not use a placeholder example.com URL.');
    }
  }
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

  for (const relPath of SUBMISSION_ALLOWLIST) {
    for (const rule of FORBIDDEN_PATH_PATTERNS) {
      if (rule.test(relPath)) {
        throw new Error(`Refusing to package forbidden file path: ${relPath}`);
      }
    }
    const absPath = path.join(PROJECT_ROOT, relPath);
    if (!fs.existsSync(absPath)) {
      throw new Error(`Required submission artifact is missing: ${relPath}`);
    }
    const content = fs.readFileSync(absPath);
    if (relPath.endsWith('.png')) {
      validatePngIcon(relPath, content);
    } else {
      const text = content.toString('utf8');
      for (const check of FORBIDDEN_CONTENT_PATTERNS) {
        if (check.pattern.test(text)) {
          throw new Error(`Refusing to package ${relPath}: detected ${check.label}.`);
        }
      }
    }
    entries.push({ archivePath: relPath, content });
    byPath.set(relPath, content);
  }

  validateManifests(byPath);
  return entries;
}

export function createSubmissionPackage() {
  const entries = validateAndLoadEntries();
  fs.mkdirSync(OUTPUT_DIR, { recursive: true });
  const zipBuffer = buildZip(entries);
  fs.writeFileSync(OUTPUT_ZIP, zipBuffer);
  return {
    outputPath: OUTPUT_ZIP,
    sizeBytes: zipBuffer.length,
    files: entries.map((e) => ({ path: e.archivePath, bytes: e.content.length })),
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
}
