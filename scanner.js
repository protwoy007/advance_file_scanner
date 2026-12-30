import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import zlib from "node:zlib";
import { Readable } from "node:stream";
import yauzl from "yauzl";
import tar from "tar-stream";

export const APP = "Zip Scanner";
export const AUTHOR = "Khaled";
export const YEAR = "2026";
export const CREDIT = `${AUTHOR} ${YEAR}`;

export const MAX_UPLOAD = 8 * 1024 ** 3;
const CHUNK = 8 * 1024 ** 2;
const OVERLAP = 8192;
const PDF_CAP = 256 * 1024 ** 2;
const PACK_CAP = 512 * 1024 ** 2;
const READ_CAP = 1024 ** 3;
const MAX_TOTAL = 40 * 1024 ** 3;
const NESTED_BUDGET = 16 * 1024 ** 3;
const NESTED_INFLATE_CAP = 256 * 1024 ** 2;
const MAX_ENTRIES = 1000000;
const MAX_DEPTH = 8;
const MAX_FINDINGS = 60000;
const MAX_ITEMS = 400;
const MAX_LIST = 3000;
const MAX_VENDOR = 300;
const PER_TYPE = 25;
const PER_FILE = 300;
const GITHUB_HARD = 100 * 1024 ** 2;
const GITHUB_WARN = 50 * 1024 ** 2;
export const MAX_JOBS = 6;

const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };
const IMAGE_EXT = new Set([
  ".png", ".jpg", ".jpeg", ".jfif", ".gif", ".bmp", ".webp", ".tif", ".tiff", ".heic", ".heif", ".ico",
]);
const ARCHIVES = new Set(["zip", "tar", "gz", "bz2", "xz"]);
const OFFICE_RX = /(?:^|\/)(?:word|xl|ppt)\/.+\.xml$|(?:^|\/)content\.xml$/;
const TAGS_RX = /<[^>]*>/g;
const BN_DIGIT_RX = /[\u09E6-\u09EF]/g;
const GIT_LOOSE_RX = /(?:^|\/)\.git\/objects\/[0-9a-f]{2}\/[0-9a-f]{38}$/;
const GIT_PACK_RX = /(?:^|\/)\.git\/objects\/pack\/[^/]+\.pack$/;
const PDF_KERN_RX = /\)\s*-?\d+(?:\.\d+)?\s*\(/g;
const PDF_STR_RX = /\(((?:\\.|[^\\()])*)\)/gs;
const PDF_ESC_RX = /\\([()\\])/g;
const LOCAL_REV_RX = /^[A-Za-z0-9._%+\-]+/;
const DOMAIN_RX = /^[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,24}/;
const URL_AUTH_REAL_RX = /:\/\/[^\s/@]*:$/;
const NONPRINT_RX = /[\x00-\x08\x0e-\x1f\x7f\ufffd]/g;
const VENDOR_RX = /(?:^|\/)(?:node_modules|site-packages|\.venv|venv|__pycache__|bower_components|\.tox)(?:\/|$)/;

const TYPED_EXT = [".ts", ".tsx", ".kt", ".kts", ".swift", ".java", ".cs", ".dart", ".scala", ".go", ".rs"];

export function mask(s) {
  const t = String(s).trim();
  if (t.length <= 3) return "*".repeat(t.length);
  if (t.length <= 8) return t.slice(0, 2) + "*".repeat(t.length - 2);
  return t.slice(0, 4) + "*".repeat(Math.min(t.length - 6, 12)) + t.slice(-2);
}

function entropy(s) {
  if (!s) return 0;
  const counts = new Map();
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let h = 0;
  const n = s.length;
  for (const c of counts.values()) {
    const p = c / n;
    h -= p * Math.log2(p);
  }
  return h;
}

function luhn(d) {
  let sum = 0;
  let alt = false;
  for (let i = d.length - 1; i >= 0; i--) {
    let n = d.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function bnToAscii(str) {
  if (!/[\u09E6-\u09EF]/.test(str)) return str;
  return str.replace(BN_DIGIT_RX, (ch) => String(ch.charCodeAt(0) - 0x09e6));
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

const PLACEHOLDER = /^(?:(?:your|my)[_ -]|example|sample|changeme|change_me|placeholder|dummy|xxx+|\*+|<.*>|\$\{.*\}|\{\{.*\}\}|%.*%|none$|null$|true$|false$|undefined|todo|password|secret|string$|required|empty|enter|insert|replace)/i;
const ENVREF = /^(?:\$[A-Za-z_{(]|%\w+%$|\{\{|<)/;
const VARLIKE = /^[A-Za-z_][A-Za-z_.]*(?:\(\))?$/;
const CALLISH = /^[A-Za-z_][\w.]*[(\[]/;
const CAMEL = /^[a-z]+(?:[A-Z][a-z]+)+$/;
const CODEY = ["process.env", "getenv", "environ", "config.", "input(", "getpass", "request.", "args.", "params[", "self.", "this."];
const BAD_PASS = new Set(["password", "pass", "pwd", "secret", "xxx", "xxxx", "user", "username", "changeme", "yourpassword", "your_password", "pw", "passwd", "token", "apikey"]);
const BAD_TLD = new Set(["png", "jpg", "jpeg", "gif", "svg", "webp", "css", "js", "map", "woff", "woff2", "ttf", "eot", "ico", "bmp", "local", "internal"]);
const BAD_MAIL = ["@example.com", "@example.org", "@example.net", "@test.com", "@localhost", "@domain.com", "@email.com", "@yourdomain.com"];
const GENERIC_USERS = new Set([
  "public", "default", "default user", "all users", "administrator", "admin", "user", "users", "username", "name",
  "your-name", "yourname", "your_name", "you", "me", "example", "root", "runner", "runneradmin", "vsts", "travis",
  "circleci", "ubuntu", "debian", "docker", "app", "node", "build", "builder", "jenkins", "vagrant", "pi",
  "ec2-user", "azureuser", "guest", "shared", "www-data", "git", "gitpod", "codespace", "vscode", "dev",
  "developer", "test", "tester", "localuser", "wdagutilityaccount", "defaultuser0", "desktop", "documents",
  "downloads",
]);
const GENERIC_AUTHORS = new Set([
  "python-docx", "openpyxl", "microsoft office user", "administrator", "admin", "user", "unknown", "windows user",
  "author", "owner", "anonymous", "libreoffice", "microsoft", "word", "excel", "powerpoint", "adobe", "canva",
  "pptx", "default", "none", "n/a",
]);
const WELL_KNOWN_IPS = new Set([
  "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220", "4.4.4.4",
]);

function genericSecret(v) {
  if (PLACEHOLDER.test(v) || ENVREF.test(v)) return null;
  const last = v[v.length - 1];
  if (last === "[" || last === "(" || last === "{" || v.startsWith("/") || v.startsWith("./") || v.startsWith("../") || v.includes("://") || CALLISH.test(v)) {
    return null;
  }
  const low = v.toLowerCase();
  if (CODEY.some((t) => low.includes(t))) return null;
  if (VARLIKE.test(v) && (v.includes("_") || v.includes(".") || v.endsWith("()") || CAMEL.test(v))) return null;
  if (new Set(v).size <= 2) return null;
  return v.length >= 16 && entropy(v) >= 3.3 ? "high" : "medium";
}

function apiTail(v) {
  const tail = v.slice(3);
  return /\d/.test(tail) && /[A-Za-z]/.test(tail) && entropy(tail) >= 3.2;
}

function urlPassword(v) {
  const low = v.toLowerCase();
  if (BAD_PASS.has(low) || /^[*x]+$/.test(low)) return false;
  if (/^[$<{%\[]/.test(v) || v.includes("${")) return false;
  return true;
}

function emailOk(v) {
  const low = v.toLowerCase();
  const tld = low.slice(low.lastIndexOf(".") + 1);
  if (BAD_TLD.has(tld) || BAD_MAIL.some((s) => low.endsWith(s))) return false;
  return !low.includes("noreply") && !low.includes("no-reply");
}

function cardOk(v) {
  const d = v.replace(/\D/g, "");
  const n = d.length;
  if (n < 13 || n > 19 || new Set(d).size < 4 || !"3456".includes(d[0]) || !luhn(d)) return false;
  const brand =
    (d[0] === "4" && (n === 13 || n === 16 || n === 19)) ||
    (["51", "52", "53", "54", "55"].includes(d.slice(0, 2)) && n === 16) ||
    (["34", "37"].includes(d.slice(0, 2)) && n === 15) ||
    (d.slice(0, 4) === "6011" && n === 16) ||
    (["35", "65"].includes(d.slice(0, 2)) && n === 16) ||
    (d.slice(0, 2) === "62" && n >= 16 && n <= 19);
  return brand ? "high" : "medium";
}

function intlPhone(v) {
  const n = v.replace(/\D/g, "").length;
  return n >= 9 && n <= 15;
}

function idDigits(v) {
  return new Set(v.replace(/\D/g, "")).size > 3;
}

function userName(v) {
  const n = v.trim().toLowerCase();
  if (!n || GENERIC_USERS.has(n) || n.startsWith(".")) return false;
  return !/[%${}<>\[\]*]/.test(n);
}

function commitOk(v) {
  const low = v.toLowerCase();
  return !low.includes("noreply") && !low.includes("[bot]");
}

function authorOk(v) {
  const n = v.trim().toLowerCase();
  if (n.length < 3 || GENERIC_AUTHORS.has(n)) return false;
  return !["microsoft", "adobe", "libreoffice", "canva", "python", "wps"].some((p) => n.startsWith(p));
}

function addressOk(v) {
  const t = v.trim();
  if (t.split(/\s+/).length < 3 && !t.includes(",")) return false;
  if (/^(?:0x[0-9a-fA-F]+|[\d.:]+)$/.test(t)) return false;
  const low = t.toLowerCase();
  return !["process.env", "getenv", "request.", "self.", "this.", "{{", "${", "<%"].some((tok) => low.includes(tok));
}

function publicIp(v) {
  const parts = v.split(".").map((x) => Number(x));
  if (parts.length !== 4 || parts.some((x) => !Number.isInteger(x) || x < 0 || x > 255) || WELL_KNOWN_IPS.has(v)) {
    return false;
  }
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127 || a >= 224 || Math.max(...parts) < 32) return false;
  if ((a === 169 && b === 254) || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 100 && b >= 64 && b <= 127)) {
    return false;
  }
  if ((a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)) {
    return false;
  }
  return true;
}

/* --- Additional future-proof validators & smart logic --- */

function ibanOk(raw) {
  const s = raw.replace(/[\s-]/g, "").toUpperCase();
  if (s.length < 15 || s.length > 34 || !/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(s)) return false;
  const rearranged = s.slice(4) + s.slice(0, 4);
  let rem = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const ch = rearranged.charCodeAt(i);
    if (ch >= 48 && ch <= 57) {
      rem = (rem * 10 + (ch - 48)) % 97;
    } else if (ch >= 65 && ch <= 90) {
      const val = ch - 55;
      rem = (rem * 100 + val) % 97;
    } else {
      return false;
    }
  }
  return rem === 1;
}

function highEntropyOk(v) {
  if (PLACEHOLDER.test(v) || ENVREF.test(v)) return false;
  const low = v.toLowerCase();
  if (CODEY.some((t) => low.includes(t))) return false;
  if (new Set(v).size < 6) return false;
  return entropy(v) >= 3.5;
}

function hexEntropyOk(v) {
  return new Set(v.toLowerCase()).size >= 6 && entropy(v) >= 3.0;
}

function futurePrefixOk(v) {
  const parts = v.split("_");
  const tail = parts[parts.length - 1] || "";
  if (tail.length < 16 || PLACEHOLDER.test(tail)) return false;
  return /\d/.test(tail) && /[A-Za-z]/.test(tail) && entropy(tail) >= 3.3;
}

function aadhaarOk(v) {
  const d = v.replace(/[\s-]/g, "");
  return /^\d{12}$/.test(d) && d[0] !== "0" && d[0] !== "1" && new Set(d).size > 3;
}

function mnemonicOk(v) {
  const words = v.trim().split(/\s+/);
  if (words.length !== 12 && words.length !== 15 && words.length !== 18 && words.length !== 21 && words.length !== 24) {
    return false;
  }
  // Require mostly distinct lowercase alpha words
  return words.every((w) => /^[a-z]{3,8}$/.test(w)) && new Set(words).size >= Math.floor(words.length * 0.8);
}

const B64_BLOB_RX = /(?:^|[\s"'=:,])([A-Za-z0-9+/]{24,512}={0,2})(?=$|[\s"',;)\]}])/g;
const DECODED_SECRET_RX = /(?:-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}|xox[baprs]-[A-Za-z0-9-]{10,}|(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis):\/\/[^\s:/@]+:[^\s@/]+@|"type"\s*:\s*"service_account")/;

function findEncodedSecrets(text, limit) {
  const hits = [];
  if (text.length < 40) return hits;
  B64_BLOB_RX.lastIndex = 0;
  let m;
  let inspected = 0;
  while ((m = B64_BLOB_RX.exec(text)) !== null) {
    const b64 = m[1];
    const start = m.index + m[0].indexOf(b64);
    if (start >= limit) break;
    if (++inspected > 250) break;
    if (b64.length % 4 !== 0 || new Set(b64).size < 10) continue;
    try {
      const dec = Buffer.from(b64, "base64").toString("utf8");
      if (dec.length < 16) continue;
      const printable = dec.replace(/[\x09\x0a\x0d\x20-\x7e]/g, "").length;
      if (printable > dec.length * 0.15) continue;
      if (DECODED_SECRET_RX.test(dec)) {
        hits.push([start, start + b64.length, b64]);
      }
    } catch {
      // ignore invalid base64
    }
    if (m[0].length === 0) B64_BLOB_RX.lastIndex++;
  }
  return hits;
}

function* findEmails(text, limit) {
  let i = text.indexOf("@");
  while (i !== -1 && i < limit) {
    const before = text.slice(Math.max(0, i - 64), i);
    const rev = before.split("").reverse().join("");
    const m1 = LOCAL_REV_RX.exec(rev);
    if (m1) {
      const after = text.slice(i + 1, Math.min(text.length, i + 260));
      const m2 = DOMAIN_RX.exec(after);
      if (m2) {
        const s = i - m1[0].length;
        const e = i + 1 + m2[0].length;
        const lead = text.slice(Math.max(0, s - 80), s);
        if (!URL_AUTH_REAL_RX.test(lead)) {
          yield [s, e, text.slice(s, e)];
        }
      }
    }
    i = text.indexOf("@", i + 1);
  }
}

const NUMRUN = /[0-9][0-9 .\-()]{5,200}[0-9]/g;
const BD_HINT = /01|88/;
const CARD_HINT = /[3-6][0-9]{12}|[3-6][0-9]{3}[ -][0-9]{4}[ -][0-9]{4}/;

const gateCard = (c) => c.length >= 13 && CARD_HINT.test(c);
const gateBd = (c) => c.length >= 10 && BD_HINT.test(c);
const gateIntl = (c, buf, s) => s > 0 && buf[s - 1] === "+" && c.length >= 8;
const gateId = (c) => c.length >= 10 && (c.match(/-/g) || []).length >= 2;
const gateIp = (c) => c.length >= 7 && (c.match(/\./g) || []).length >= 3;
const gateTg = (c, buf, s, e) => c.length >= 8 && buf[e] === ":";

function beforeNot(chars) {
  const bad = new Set(chars);
  return (buf, s) => s === 0 || !bad.has(buf[s - 1]);
}

const DIGITS = "0123456789";
const WORDCH = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_";
const LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const NO_NUM = beforeNot(DIGITS + ".");
const NO_CARD = beforeNot(WORDCH + ".");
const NO_NUMDASH = beforeNot(DIGITS + LETTERS + "-");
const NO_PHONE = beforeNot(DIGITS + LETTERS + "+");
const NO_WORD = beforeNot(WORDCH);
const NO_WORDPLUS = beforeNot(WORDCH + "+");
const IDENT_RX = /^[A-Za-z][A-Za-z0-9]*$/;

function secretCtx(buf, s, e, rec) {
  if (s > 0 && (buf[s - 1] === '"' || buf[s - 1] === "'")) return true;
  const last = rec.chain[rec.chain.length - 1].toLowerCase();
  if (!TYPED_EXT.some((ext) => last.endsWith(ext))) return true;
  const v = buf.slice(s, e);
  if (IDENT_RX.test(v)) {
    let caps = 0;
    for (let i = 0; i < v.length; i++) {
      const code = v.charCodeAt(i);
      if (code >= 65 && code <= 90) caps++;
    }
    if (caps >= 2 || !/\d/.test(v)) return false;
  }
  return true;
}

class Rule {
  constructor(label, sev, cat, needles, rxSource, opts = {}) {
    this.label = label;
    this.sev = sev;
    this.cat = cat;
    this.needles = needles;
    this.flags = opts.flags || "";
    this.rx = rxSource ? new RegExp(rxSource, "gd" + this.flags) : null;
    this.group = opts.group || 0;
    this.check = opts.check || null;
    this.mask = !opts.show;
    this.finder = opts.finder || null;
    this.edge = opts.edge || null;
    this.back = opts.back ?? 48;
    this.fwd = opts.fwd ?? 330;
    this.num = opts.num || null;
  }
}

const RULES = [
  new Rule("Private key", "critical", "secret", ["private key"],
    "-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----", { show: true }),
  new Rule("PuTTY private key", "critical", "secret", ["putty-user-key-file"],
    "PuTTY-User-Key-File-\\d", { show: true }),
  new Rule("AWS access key ID", "critical", "secret", ["akia", "asia"],
    "\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b"),
  new Rule("AWS secret key", "critical", "secret", ["aws"],
    "aws[\\w .-]{0,30}(?:secret|sk)[\\w .-]{0,30}[\"'=:\\s]{1,6}([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])",
    { group: 1, flags: "i" }),
  new Rule("GitHub token", "critical", "secret", ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"],
    "\\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})\\b"),
  new Rule("GitLab token", "critical", "secret", ["glpat-"],
    "\\bglpat-[A-Za-z0-9_-]{20,}"),
  new Rule("Hugging Face token", "high", "secret", ["hf_"],
    "\\bhf_[A-Za-z0-9]{34,}\\b"),
  new Rule("OpenAI or Anthropic key", "critical", "secret", ["sk-"],
    "\\bsk-(?:ant-|proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}", { check: apiTail }),
  new Rule("Stripe live key", "critical", "secret", ["_live_"],
    "\\b[sr]k_live_[0-9a-zA-Z]{20,}\\b"),
  new Rule("Google API key", "high", "secret", ["aiza"],
    "\\bAIza[0-9A-Za-z_\\-]{35}\\b"),
  new Rule("Google OAuth secret", "high", "secret", ["gocspx-"],
    "\\bGOCSPX-[A-Za-z0-9_-]{20,}"),
  new Rule("Google access token", "high", "secret", ["ya29."],
    "\\bya29\\.[A-Za-z0-9_-]{30,}"),
  new Rule("Service-account JSON", "critical", "secret", ["service_account"],
    "\"type\"\\s*:\\s*\"service_account\"", { show: true }),
  new Rule("Slack token", "high", "secret", ["xox"],
    "\\bxox[baprs]-[A-Za-z0-9-]{10,}\\b"),
  new Rule("Slack webhook", "high", "secret", ["hooks.slack.com"],
    "https://hooks\\.slack\\.com/services/[A-Za-z0-9/]+"),
  new Rule("Discord webhook", "high", "secret", ["discord"],
    "https://(?:ptb\\.|canary\\.)?discord(?:app)?\\.com/api/webhooks/\\d+/[\\w-]+"),
  new Rule("Discord bot token", "high", "secret", [],
    "[MNO][A-Za-z\\d_-]{23,25}\\.[A-Za-z\\d_-]{6}\\.[A-Za-z\\d_-]{27,}", { edge: NO_WORD }),
  new Rule("Telegram bot token", "high", "secret", [],
    "(?<!\\d)\\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])", { fwd: 48, num: gateTg }),
  new Rule("SendGrid key", "high", "secret", ["sg."],
    "\\bSG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43}\\b"),
  new Rule("Mailgun key", "high", "secret", ["key-"],
    "\\bkey-[0-9a-f]{32}\\b"),
  new Rule("npm token", "high", "secret", ["npm_"],
    "\\bnpm_[A-Za-z0-9]{36}\\b"),
  new Rule("PyPI token", "high", "secret", ["pypi-"],
    "\\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}"),
  new Rule("Shopify token", "high", "secret", ["shp"],
    "\\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\\b"),
  new Rule("DigitalOcean token", "high", "secret", ["_v1_"],
    "\\bdo[por]_v1_[a-f0-9]{64}\\b"),
  new Rule("Azure storage key", "critical", "secret", ["accountkey="],
    "AccountKey=([A-Za-z0-9+/]{40,}={0,2})", { group: 1, flags: "i" }),
  new Rule("Kubernetes client key", "critical", "secret", ["client-key-data"],
    "client-key-data:[ \\t]*([A-Za-z0-9+/=]{40,})", { group: 1 }),
  new Rule("Database URL with password", "critical", "secret", ["://"],
    "\\b(?:mongodb(?:\\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|rediss|amqps?|mssql|sqlserver)://[^\\s:/@\"'<>]+:([^\\s@/\"'<>]+)@[^\\s\"'<>]+",
    { group: 1, check: urlPassword }),
  new Rule("URL with embedded login", "high", "secret", ["://"],
    "\\b(?:https?|ftps?|sftp|ssh|git)://[^\\s:/@\"'<>]{1,64}:([^\\s@/\"'<>]{3,})@[A-Za-z0-9.-]+",
    { group: 1, check: urlPassword }),
  new Rule("JWT", "high", "secret", ["eyj"],
    "\\beyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}"),
  new Rule("Bearer token", "high", "secret", ["bearer"],
    "authorization[\"']?[ \\t]*[:=][ \\t]*[\"']?bearer[ \\t]+([A-Za-z0-9._~+/=-]{20,})",
    { group: 1, flags: "i" }),
  new Rule("Basic auth header", "high", "secret", ["basic"],
    "authorization[\"']?[ \\t]*[:=][ \\t]*[\"']?basic[ \\t]+([A-Za-z0-9+/=]{12,})",
    { group: 1, flags: "i" }),
  new Rule("Docker registry login", "high", "secret", ['"auth"'],
    '"auth"\\s*:\\s*"([A-Za-z0-9+/=]{16,})"', { group: 1 }),
  new Rule(
    "Hard-coded password or secret", "medium", "secret",
    [
      "password", "passwd", "pwd", "passphrase", "secret", "api_key", "api-key", "apikey",
      "access_key", "access-key", "accesskey", "access_token", "access-token", "accesstoken",
      "auth_token", "auth-token", "authtoken", "private_key", "private-key", "privatekey",
    ],
    "(?:password|passwd|pwd|passphrase|secret|api[_-]?key|access[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret)s?[\"']?[ \\t]*[:=]{1,2}>?[ \\t]*[\"']?([^\\s\"',;#`<>)]{6,200})",
    { group: 1, flags: "i", check: genericSecret, edge: secretCtx, back: 24, fwd: 280 }
  ),
  new Rule("National ID number", "high", "personal", ["nid", "national"],
    "\\b(?:nid|national[\\s_-]*id(?:entity)?)(?:[\\s_-]*(?:no|number|card|num))?\\D{0,15}(\\d{10}|\\d{13}|\\d{17})\\b",
    { group: 1, flags: "i" }),
  new Rule("Birth registration number", "high", "personal", ["birth"],
    "birth[\\s_-]*(?:reg\\w*[\\s_-]*)?(?:no|number|num|id)\\b\\D{0,15}(\\d{17}|\\d{13})\\b",
    { group: 1, flags: "i" }),
  new Rule("Passport number", "high", "personal", ["passport"],
    "passport[\\s_-]*(?:no|number|num|#)?\\.?\\W{0,6}([A-Z]{1,2}\\d{6,9})\\b",
    { group: 1, flags: "i" }),
  new Rule("Tax ID (TIN)", "medium", "personal", ["tin"],
    "\\b(?:e-?tin|tin)(?:[\\s_-]*(?:no|number|num))?\\b\\D{0,10}(\\d{12})\\b",
    { group: 1, flags: "i" }),
  new Rule("Bank account number", "medium", "personal", ["account", "a/c"],
    "\\b(?:account|a/c)[\\s_.-]*(?:(?:no|number|num)\\b|#)\\.?\\D{0,10}(\\d{10,16})\\b",
    { group: 1, flags: "i" }),
  new Rule("Credit card number", "medium", "personal", [],
    "(?:\\d{13,}|\\d{4}[ -]\\d{4}[ -]\\d{4}[ -]\\d{1,7}|\\d{4}[ -]\\d{6}[ -]\\d{4,5})(?![A-Za-z0-9_]|\\.\\d)",
    { check: cardOk, edge: NO_CARD, fwd: 6, num: gateCard }),
  new Rule("Phone number (Bangladesh)", "medium", "personal", [],
    "(?:\\+?880[ -]?|\\+?88[ -]?0|0)1[3-9]\\d{2}[ -]?\\d{3}[ -]?\\d{3}(?![0-9A-Za-z])",
    { edge: NO_PHONE, fwd: 6, num: gateBd }),
  new Rule("Phone number (international)", "medium", "personal", [],
    "\\+(?!88[ -]?0)[1-9]\\d{0,2}[ .-]?\\(?\\d{2,4}\\)?[ .-]?\\d{3,4}[ .-]?\\d{3,4}(?![0-9A-Za-z])",
    { check: intlPhone, edge: NO_WORDPLUS, fwd: 6, num: gateIntl }),
  new Rule("Date of birth", "medium", "personal", ["birth", "dob", "born"],
    "(?:date[\\s_-]*of[\\s_-]*birth|birth[\\s_-]*date|birthday|\\bdob\\b|\\bborn(?:[ \\t]+on)?\\b)\\W{0,8}(\\d{1,4}[-/. ]\\d{1,2}[-/. ]\\d{1,4}|\\d{1,2}(?:st|nd|rd|th)?[ \\t]+[A-Za-z]{3,9}\\.?,?[ \\t]+\\d{4})",
    { group: 1, flags: "i" }),
  new Rule("Home address", "low", "personal", ["address"],
    "\\b(?:home|present|permanent|current|mailing|residential|postal)[\\s_-]*address[ \\t]*[:=][ \\t]*[\"']?([^\\n\"']{12,140})",
    { group: 1, flags: "i", check: addressOk }),
  new Rule("ID number pattern (###-##-####)", "low", "personal", [],
    "\\d{3}-\\d{2}-\\d{3,5}(?![0-9A-Za-z-])",
    { check: idDigits, edge: NO_NUMDASH, fwd: 6, num: gateId }),
  new Rule("Your user name in a folder path", "medium", "personal", ["users", "home"],
    "\\b[A-Z]:(?:\\\\{1,4}|/)Users(?:\\\\{1,4}|/)([^\\\\/:*?\"<>|\\r\\n]{1,40}?)(?:\\\\|/)",
    { group: 1, flags: "i", check: userName }),
  new Rule("Your user name in a folder path", "medium", "personal", ["/users/"],
    "/Users/([^/\\s\"'<>\\\\]{1,40})/",
    { group: 1, check: userName }),
  new Rule("Your user name in a folder path", "medium", "personal", ["/home/"],
    "/home/([^/\\s\"'<>\\\\]{1,40})/",
    { group: 1, check: userName }),
  new Rule("Git commit identity", "medium", "personal", ["author ", "committer "],
    "^(?:author|committer) [^<\\r\\n]{1,80} <([^>\\r\\n]{3,100})> \\d{9,11} [+-]\\d{4}",
    { group: 1, flags: "m", check: commitOk }),
  new Rule("Author name in document", "low", "personal",
    ["creator>", "lastmodifiedby>", "<company>", "<manager>"],
    "<(?:dc:creator|cp:lastModifiedBy|meta:initial-creator|Company|Manager)>([^<]{2,100})</",
    { group: 1, flags: "i", check: authorOk }),
  new Rule("Author name in PDF", "low", "personal", ["/author"],
    "/Author[ \\t]*\\(([^)]{2,100})\\)",
    { group: 1, flags: "i", check: authorOk }),
  new Rule("Public IP address", "low", "personal", [],
    "\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}(?!\\d|\\.\\d)",
    { check: publicIp, edge: NO_NUM, fwd: 6, num: gateIp }),
  new Rule("Email address", "low", "personal", ["@"], null,
    { check: emailOk, finder: findEmails }),

  /* --- Expanded modern & future-proof secret patterns --- */
  new Rule("Groq API key", "critical", "secret", ["gsk_"],
    "\\bgsk_[A-Za-z0-9]{48,}\\b", { check: highEntropyOk }),
  new Rule("xAI / Grok API key", "critical", "secret", ["xai-"],
    "\\bxai-[A-Za-z0-9_-]{40,}", { check: highEntropyOk }),
  new Rule("Perplexity API key", "critical", "secret", ["pplx-"],
    "\\bpplx-[A-Za-z0-9]{40,}\\b", { check: highEntropyOk }),
  new Rule("OpenRouter API key", "critical", "secret", ["sk-or-v1-"],
    "\\bsk-or-v1-[a-f0-9]{48,}\\b", { check: hexEntropyOk }),
  new Rule("Replicate API token", "critical", "secret", ["r8_"],
    "\\br8_[A-Za-z0-9]{36,}\\b", { check: highEntropyOk }),
  new Rule("ElevenLabs API key", "high", "secret", ["sk_"],
    "\\bsk_[a-f0-9]{48}\\b", { check: hexEntropyOk }),
  new Rule("ElevenLabs config key", "high", "secret", ["elevenlabs", "eleven_labs", "eleven-labs"],
    "eleven[_-]?labs[\\w .-]{0,24}[\"'=:\\s]{1,6}[\"']?([A-Za-z0-9_]{32,64})",
    { group: 1, flags: "i", check: highEntropyOk }),
  new Rule("AI provider API key", "high", "secret", ["cohere", "mistral", "deepseek", "together", "fireworks", "gemini", "vertex"],
    "(?:cohere|mistral|deepseek|together|fireworks|gemini)[\\w .-]{0,24}(?:api[_-]?key|token|secret)[\"'=:\\s]{1,6}[\"']?([A-Za-z0-9_-]{24,120})",
    { group: 1, flags: "i", check: highEntropyOk }),
  new Rule("Cloudflare API token", "high", "secret", ["cloudflare", "cf_api_token", "cf_token"],
    "(?:cloudflare|cf)[\\w .-]{0,20}(?:api[_-]?token|token|key)[\"'=:\\s]{1,6}[\"']?([A-Za-z0-9_-]{32,64})",
    { group: 1, flags: "i", check: highEntropyOk }),
  new Rule("Vercel token", "critical", "secret", ["vercel_"],
    "\\bvercel_[A-Za-z0-9_-]{24,}", { check: highEntropyOk }),
  new Rule("Netlify token", "critical", "secret", ["nfp_"],
    "\\bnfp_[A-Za-z0-9]{36,}\\b", { check: highEntropyOk }),
  new Rule("Supabase token or key", "critical", "secret", ["sbp_", "sb_secret_"],
    "\\b(?:sbp_[a-f0-9]{40}|sb_secret_[A-Za-z0-9_-]{24,})\\b"),
  new Rule("PlanetScale credential", "critical", "secret", ["pscale_"],
    "\\bpscale_(?:pw|tkn|oauth)_[A-Za-z0-9_.\\-=]{32,}"),
  new Rule("Neon API token", "critical", "secret", ["napi_"],
    "\\bnapi_[A-Za-z0-9]{48,}\\b", { check: highEntropyOk }),
  new Rule("Doppler secret token", "critical", "secret", ["dp.pt.", "dp.st.", "dp.ct.", "dp.sa."],
    "\\bdp\\.(?:pt|st|ct|sa)\\.[A-Za-z0-9._-]{32,}"),
  new Rule("HashiCorp Vault token", "critical", "secret", ["hvs."],
    "\\bhvs\\.[A-Za-z0-9_-]{24,}"),
  new Rule("Terraform Cloud token", "critical", "secret", [".atlasv1."],
    "[A-Za-z0-9]{14}\\.atlasv1\\.[A-Za-z0-9\\-_=]{60,}"),
  new Rule("Tailscale key", "critical", "secret", ["tskey-"],
    "\\btskey-(?:auth|api)-[A-Za-z0-9-]+"),
  new Rule("Datadog key", "high", "secret", ["datadog", "dd_api_key", "dd_app_key"],
    "(?:datadog|dd)[\\w .-]{0,18}(?:api|app)[_-]?key[\"'=:\\s]{1,6}[\"']?([a-f0-9]{32,40})",
    { group: 1, flags: "i", check: hexEntropyOk }),
  new Rule("Sentry auth token", "high", "secret", ["sntrys_"],
    "\\bsntrys_[A-Za-z0-9+/=]{40,}"),
  new Rule("Sentry DSN", "medium", "secret", ["sentry.io"],
    "https://[a-f0-9]{32}@[\\w.-]*sentry\\.io/\\d+"),
  new Rule("Postman API key", "high", "secret", ["pmak-"],
    "\\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\\b"),
  new Rule("Linear API key", "high", "secret", ["lin_api_"],
    "\\blin_api_[A-Za-z0-9]{40}\\b"),
  new Rule("Notion integration token", "high", "secret", ["ntn_", "secret_"],
    "\\b(?:ntn_[A-Za-z0-9]{40,}|secret_[A-Za-z0-9]{43})\\b", { check: highEntropyOk }),
  new Rule("Airtable token", "high", "secret", ["pat"],
    "\\bpat[A-Za-z0-9]{14}\\.[a-f0-9]{64}\\b"),
  new Rule("Figma access token", "high", "secret", ["figd_"],
    "\\bfigd_[A-Za-z0-9_-]{40,}"),
  new Rule("Resend API key", "high", "secret", ["re_"],
    "\\bre_[A-Za-z0-9_]{28,}\\b", { check: highEntropyOk }),
  new Rule("Brevo / Sendinblue key", "critical", "secret", ["xkeysib-"],
    "\\bxkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}\\b"),
  new Rule("Postmark server token", "high", "secret", ["postmark"],
    "postmark[\\w .-]{0,20}(?:token|key)[\"'=:\\s]{1,6}[\"']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",
    { group: 1, flags: "i" }),
  new Rule("Twilio API key", "high", "secret", ["twilio"],
    "(?:twilio[\\w .-]{0,24}[\"'=:\\s]{1,6}[\"']?)(SK[0-9a-fA-F]{32})\\b",
    { group: 1, flags: "i" }),
  new Rule("Twilio Account SID", "medium", "secret", ["twilio", "account_sid"],
    "\\b(AC[0-9a-fA-F]{32})\\b", { group: 1 }),
  new Rule("Mapbox secret token", "high", "secret", ["sk.eyj"],
    "\\bsk\\.eyJ[A-Za-z0-9_-]{20,}\\.[A-Za-z0-9_-]{10,}"),
  new Rule("Algolia admin key", "high", "secret", ["algolia"],
    "algolia[\\w .-]{0,20}(?:admin|api)[_-]?key[\"'=:\\s]{1,6}[\"']?([a-f0-9]{32})\\b",
    { group: 1, flags: "i", check: hexEntropyOk }),
  new Rule("Firebase legacy server key", "critical", "secret", ["aaaa"],
    "\\bAAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{120,}"),
  new Rule("Cloudinary URL with secret", "critical", "secret", ["cloudinary://"],
    "cloudinary://\\d{10,}:([A-Za-z0-9_-]{20,})@[A-Za-z0-9_-]+", { group: 1 }),
  new Rule("Stripe restricted or webhook key", "critical", "secret", ["rk_live_", "whsec_"],
    "\\b(?:rk_live_|whsec_)[0-9A-Za-z]{24,}\\b"),
  new Rule("Square access token", "critical", "secret", ["sq0atp-", "sq0csp-"],
    "\\bsq0(?:atp|csp)-[0-9A-Za-z\\-_]{22,43}\\b"),
  new Rule("PayPal / Braintree token", "critical", "secret", ["access_token$production$"],
    "access_token\\$production\\$[0-9a-z]{16}\\$[0-9a-f]{32}"),
  new Rule("Razorpay live key", "critical", "secret", ["rzp_live_"],
    "\\brzp_live_[A-Za-z0-9]{14,}\\b"),
  new Rule("Payment gateway secret (MFS/local)", "high", "secret", ["bkash", "nagad", "sslcommerz", "store_passwd"],
    "(?:bkash|nagad|sslcommerz|store_passwd)[\\w .-]{0,24}(?:secret|password|passwd|key)[\"'=:\\s]{1,6}[\"']?([^\\s\"',;#]{8,120})",
    { group: 1, flags: "i", check: genericSecret }),
  new Rule("Age private key", "critical", "secret", ["age-secret-key-"],
    "AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}"),
  new Rule("AWS session token", "critical", "secret", ["aws_session_token"],
    "aws_session_token[\"'=:\\s]{1,6}[\"']?([A-Za-z0-9/+=]{100,})",
    { group: 1, flags: "i" }),
  new Rule("Ethereum / EVM private key", "critical", "secret", ["private_key", "privatekey", "eth_key", "wallet_key"],
    "(?:private[_ -]?key|eth[_ -]?key|wallet[_ -]?key)[\"'=:\\s]{1,6}[\"']?(0x[0-9a-fA-F]{64})\\b",
    { group: 1, flags: "i", check: hexEntropyOk }),
  new Rule("Crypto recovery seed phrase", "critical", "secret", ["mnemonic", "seed phrase", "seed_phrase", "recovery phrase", "recovery_phrase"],
    "(?:mnemonic|seed[_ -]?phrase|recovery[_ -]?phrase)[\"'=:\\s]{1,8}[\"']?((?:[a-z]{3,8}[ \\t]+){11,23}[a-z]{3,8})",
    { group: 1, flags: "i", check: mnemonicOk }),
  new Rule("Microsoft Teams webhook", "high", "secret", ["webhook.office.com"],
    "https://[\\w.-]+\\.webhook\\.office\\.com/webhookb2/[A-Za-z0-9@/_\\-]+"),
  new Rule("Google Chat webhook", "high", "secret", ["chat.googleapis.com"],
    "https://chat\\.googleapis\\.com/v1/spaces/[A-Za-z0-9_\\-/]+\\?key=[A-Za-z0-9_\\-]+"),
  new Rule("Signing or encryption key", "high", "secret",
    ["jwt_secret", "signing_key", "encryption_key", "master_key", "webhook_secret", "session_secret", "private_salt", "app_secret"],
    "(?:jwt[_-]?secret|signing[_-]?key|encryption[_-]?key|master[_-]?key|webhook[_-]?secret|session[_-]?secret|private[_-]?salt|app[_-]?secret)[\"'=:\\s]{1,6}[\"']?([^\\s\"',;#<>]{12,180})",
    { group: 1, flags: "i", check: genericSecret }),
  new Rule("Refresh or ID token (hard-coded)", "high", "secret", ["refresh_token", "id_token"],
    "(?:refresh[_-]?token|id[_-]?token)[\"'=:\\s]{1,6}[\"']?([A-Za-z0-9._~+/=-]{28,240})",
    { group: 1, flags: "i", check: highEntropyOk }),
  new Rule("HTTP API key header", "high", "secret", ["x-api-key", "x-auth-token"],
    "(?:x-api-key|x-auth-token)[\"']?[ \\t]*[:=][ \\t]*[\"']?([A-Za-z0-9._\\-]{18,160})",
    { group: 1, flags: "i", check: highEntropyOk }),
  new Rule("Wi-Fi / PSK password", "medium", "secret", ["wpa", "psk", "wifi_pass"],
    "(?:wifi[_-]?pass(?:word)?|wpa[_-]?psk|psk)[\"'=:\\s]{1,6}[\"']?([^\\s\"',;#]{8,64})",
    { group: 1, flags: "i", check: genericSecret }),
  new Rule("Session cookie / CSRF token", "medium", "secret", ["session_id", "sessionid", "csrftoken"],
    "(?:session[_-]?id|csrftoken)[\"'=:\\s]{1,6}[\"']?([A-Za-z0-9._\\-]{20,160})",
    { group: 1, flags: "i", check: highEntropyOk }),
  new Rule("Generic live/secret prefix token", "high", "secret", ["_live_", "_prod_", "_secret_"],
    "\\b[a-z]{2,10}_(?:live|prod|secret)_[A-Za-z0-9_-]{20,120}\\b",
    { check: futurePrefixOk }),
  new Rule("Base64-encoded secret", "critical", "secret", [], null,
    { finder: findEncodedSecrets }),

  /* --- Expanded global & regional personal data --- */
  new Rule("IBAN bank account number", "high", "personal", [],
    "\\b[A-Z]{2}\\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,4})?\\b",
    { check: ibanOk }),
  new Rule("US Social Security Number (labeled)", "high", "personal", ["ssn", "social security"],
    "(?:ssn|social[\\s_-]*security(?:[\\s_-]*(?:no|number|#))?)\\W{0,8}(\\d{3}-\\d{2}-\\d{4})\\b",
    { group: 1, flags: "i", check: idDigits }),
  new Rule("Aadhaar number (labeled)", "high", "personal", ["aadhaar", "aadhar"],
    "(?:aadhaa?r)(?:[\\s_-]*(?:no|number|#))?\\W{0,8}(\\d{4}[ -]?\\d{4}[ -]?\\d{4})\\b",
    { group: 1, flags: "i", check: aadhaarOk }),
  new Rule("Indian PAN number (labeled)", "high", "personal", ["pan"],
    "\\bpan(?:[\\s_-]*(?:no|number|card|#))?\\W{0,6}([A-Z]{5}\\d{4}[A-Z])\\b",
    { group: 1, flags: "i" }),
  new Rule("UK National Insurance number", "high", "personal", ["nino", "national insurance"],
    "(?:nino|national[\\s_-]*insurance)\\W{0,8}([A-CEGHJ-PR-TW-Z]{2}\\d{6}[A-D])\\b",
    { group: 1, flags: "i" }),
  new Rule("MFS wallet number (bKash/Nagad/Rocket)", "medium", "personal", ["bkash", "nagad", "rocket"],
    "(?:bkash|nagad|rocket)\\W{0,10}((?:\\+?880[ -]?|0)1[3-9]\\d{2}[ -]?\\d{3}[ -]?\\d{3})\\b",
    { group: 1, flags: "i" }),
];

const NUM_RULES = RULES.filter((r) => r.num !== null);

const FILE_RULES = [
  [/(^|\/)id_(rsa|dsa|ecdsa|ed25519)$/, "critical", "SSH private key file", "id_*", null],
  [/(^|\/)\.aws\/credentials$/, "critical", "AWS credentials file", ".aws/", null],
  [/(^|\/)\.git-credentials$/, "critical", "Git credentials file", ".git-credentials", null],
  [/(^|\/)application_default_credentials\.json$/, "critical", "Google Cloud credentials file", "@name", null],
  [/(^|\/)\.env(\.[^/]+)?$/, "high", ".env file", ".env",
    (p) => ![".example", ".sample", ".template", ".dist", ".defaults"].some((s) => p.endsWith(s))],
  [/\.(pem|key|p12|pfx|jks|keystore|ppk|p8)$/, "high", "Key or certificate file", "@ext", null],
  [/(^|\/)(credentials?|secrets?)\.(json|ya?ml|txt|xml|ini|toml|properties)$/, "high", "Credentials file", "@name", null],
  [/(^|\/)(\.npmrc|\.pypirc|\.netrc|_netrc|\.htpasswd|wp-config\.php|\.dockercfg)$/, "high",
    "Config file with credentials", "@name", null],
  [/(^|\/)\.docker\/config\.json$/, "high", "Docker login file", ".docker/", null],
  [/(^|\/)(passwords?|logins?)\.(txt|csv|xlsx?|json|docx?)$/, "high", "Password list", "@name", null],
  [/(^|\/)(\.bash_history|\.zsh_history|\.python_history|\.psql_history|\.mysql_history|\.node_repl_history|consolehost_history\.txt)$/,
    "high", "Shell history file", "@name", null],
  [/(^|\/)(login data|cookies|web data|key4\.db|logins\.json|cookies\.sqlite)$/, "high",
    "Browser password or cookie store", "@name", null],
  [/(^|\/)(keystore|signing|secrets?)\.properties$/, "high", "Android signing or secrets file", "@name", null],
  [/(^|\/)local\.properties$/, "medium", "Android local.properties (holds your SDK path and user name)",
    "local.properties", null],
  [/\.tfstate(\.backup)?$/, "high", "Terraform state (contains secrets)", "*.tfstate*", null],
  [/\.tfvars$/, "medium", "Terraform variables", "*.tfvars", null],
  [/(^|\/)\.kube\/config$|(^|\/)kubeconfig$/, "high", "Kubernetes config", "@name", null],
  [/\.kdbx?$|(^|\/)wallet\.dat$|\.wallet$/, "high", "Password manager or wallet file", "@name", null],
  [/(^|\/)(nid|passport|national[-_ ]?id|driving[-_ ]?licen[sc]e|birth[-_ ]?cert\w*|ssn|tax[-_ ]?return|bank[-_ ]?statement|payslip)[^/]*\.(jpe?g|png|pdf|heic|docx?)$/,
    "high", "Possible ID document", "@name", null],
  [/(^|[/ ._-])(cv|resume|curriculum[-_ ]vitae)([ ._-][^/]*)?\.(pdf|docx?|odt|txt)$/, "medium",
    "CV or resume (phone, email, address)", "@name", null],
  [/(google-services\.json|googleservice-info\.plist)$/, "medium", "Firebase config", "@name", null],
  [/\.(sqlite3?|db|sql|bak|dump|mdb|accdb)$/, "medium", "Database or backup file", "@ext", null],
  [/(^|\/)\.ssh\//, "medium", ".ssh folder", ".ssh/", null],
  [/\.(ovpn|rdp)$/, "medium", "VPN or remote desktop config", "@ext", null],
  [/\.lnk$/, "low", "Windows shortcut (reveals local paths)", "*.lnk", null],
  [/\.log$/, "low", "Log file (may hold personal data)", "*.log", null],
  [/(^|\/)(thumbs\.db|desktop\.ini|\.ds_store)$/, "low", "System junk file", "@name", null],

  /* --- Expanded sensitive & future-proof file patterns --- */
  [/(^|\/)id_(ecdsa|ed25519)_sk$/, "critical", "FIDO2 SSH private key file", "id_*_sk", null],
  [/(^|\/)\.dev\.vars(\.[^/]+)?$/, "high", "Cloudflare Workers secrets file", ".dev.vars", null],
  [/(^|\/)\.envrc$/, "high", "direnv file (may contain secrets)", ".envrc", null],
  [/(^|\/)(\.doppler\.ya?ml|doppler\.json|\.infisical\.json|\.sops\.ya?ml)$/, "high", "Secrets manager config", "@name", null],
  [/(^|\/)(firebase-adminsdk|service[-_]?account)[^/]*\.json$/, "critical", "Service-account credentials file", "@name", null],
  [/(^|\/)config\/master\.key$|(^|\/)master\.key$/, "high", "Rails master key", "master.key", null],
  [/(^|\/)credentials\.yml\.enc$/, "medium", "Encrypted Rails credentials", "@name", null],
  [/\.(agekey|gpg|asc|pgp|cer|crt|der|mobileprovision)$/, "high", "Key, certificate or provisioning file", "@ext", null],
  [/\.(har|pcap|pcapng)$/, "high", "Network capture (contains tokens/cookies)", "@ext", null],
  [/\.(1pif|kdb)$|keepass|bitwarden/i, "high", "Password vault export", "@name", null],
  [/\.(dump|sql|bak)\.(gz|zip|bz2|xz)$/, "medium", "Compressed database backup", "@name", null],
  [/(^|\/)(cookies\.txt|token\.json|tokens\.json|session\.json|sessions\.json|oauth\.json)$/, "high", "Saved auth tokens or cookies", "@name", null],
  [/(^|\/)(\.vscode\/sftp\.json|sftp-config\.json|filezilla\.xml|sitemanager\.xml)$/, "high", "FTP / SFTP credentials file", "@name", null],
  [/(^|\/)(auth\.json|pip\.conf|\.gem\/credentials|settings\.xml|nuget\.config)$/, "medium", "Package manager config (may hold tokens)", "@name", null],
  [/(^|[/ ._-])(customers?|employees?|payroll|salary|salaries|contacts?|members?|leads?)([ ._-][^/]*)?\.(csv|xlsx?|json|sqlite3?)$/,
    "medium", "Possible personal data export", "@name", null],
];

const JUNK = {
  node_modules: "node_modules/",
  __pycache__: "__pycache__/",
  ".venv": ".venv/",
  venv: "venv/",
  ".idea": ".idea/",
  ".vs": ".vs/",
  ".gradle": ".gradle/",
  ".pytest_cache": ".pytest_cache/",
  ".mypy_cache": ".mypy_cache/",
  ".next": ".next/",
  ".nuxt": ".nuxt/",
  ".cache": ".cache/",
  ".ipynb_checkpoints": ".ipynb_checkpoints/",
  ".git": ".git/",
  ".terraform": ".terraform/",
  ".wrangler": ".wrangler/",
  ".vercel": ".vercel/",
  ".netlify": ".netlify/",
  ".turbo": ".turbo/",
  ".dart_tool": ".dart_tool/",
  ".expo": ".expo/",
  deriveddata: "DerivedData/",
};

const SEP = "[\\s._\\-]*";
const PHONE_LEAD_RX = /(?:\+?880[ .\-]{0,2}|\+?88[ .\-]{0,2}0|0)$/;

function termPattern(raw) {
  const t = bnToAscii(raw);
  const digits = t.replace(/\D/g, "");
  if (digits.length >= 7 && /^[+\d\s().\-]+$/.test(t)) {
    let d = digits;
    if (d.length === 13 && d.startsWith("880")) d = d.slice(3);
    else if (d.length === 11 && d.startsWith("01")) d = d.slice(1);
    return { pat: d.split("").join("[\\s.\\-]?"), anchor: null, lead: d.length === 10 && d[0] === "1", negFollowDigit: true };
  }
  const toks = t.split(/\s+/).filter(Boolean);
  let core = t.includes("@") ? escapeRegExp(t) : toks.map(escapeRegExp).join(SEP);
  const anchor = (t.includes("@") ? t : toks.reduce((a, b) => (b.length > a.length ? b : a), "")).toLowerCase();
  if (t.replace(/\W/g, "").length < 5) {
    core = `(?<![A-Za-z0-9])${core}(?![A-Za-z0-9])`;
  }
  return { pat: core, anchor, lead: false, negFollowDigit: false };
}

class Term {
  constructor(label, pat, anchor, span, lead, negFollowDigit) {
    this.label = label;
    this.anchor = anchor;
    this.span = span;
    this.lead = lead;
    const fullPat = negFollowDigit ? `${pat}(?!\\d)` : pat;
    this.rx = new RegExp(fullPat, "gi");
  }

  *hits(text, low, limit) {
    if (this.anchor === null) {
      this.rx.lastIndex = 0;
      let m;
      while ((m = this.rx.exec(text)) !== null) {
        let st = m.index;
        if (st >= limit) return;
        const en = st + m[0].length;
        if (this.lead && st > 0) {
          const pm = PHONE_LEAD_RX.exec(text.slice(Math.max(0, st - 8), st));
          if (pm) st = Math.max(0, st - 8) + pm.index;
        }
        yield [st, en];
        if (m[0].length === 0) this.rx.lastIndex++;
      }
      return;
    }
    const n = text.length;
    const seen = new Set();
    let i = low.indexOf(this.anchor);
    while (i !== -1 && i < limit + this.span) {
      const lo = i > this.span ? i - this.span : 0;
      const hi = i + this.span < n ? i + this.span : n;
      const slice = text.slice(lo, hi);
      this.rx.lastIndex = 0;
      let m;
      while ((m = this.rx.exec(slice)) !== null) {
        const st = lo + m.index;
        if (st >= limit) break;
        if (!seen.has(st)) {
          seen.add(st);
          yield [st, st + m[0].length];
        }
        if (m[0].length === 0) this.rx.lastIndex++;
      }
      i = low.indexOf(this.anchor, i + 1);
    }
  }
}

class Terms {
  constructor(terms) {
    this.items = [];
    const pieces = [];
    const done = new Set();
    for (const raw of (terms || []).slice(0, 60)) {
      const t = String(raw || "").trim();
      if (t.length < 3) continue;
      const { pat, anchor, lead, negFollowDigit } = termPattern(t);
      const key = `${pat}|${negFollowDigit}`;
      if (done.has(key)) continue;
      try {
        const fullPat = negFollowDigit ? `${pat}(?!\\d)` : pat;
        const item = new Term(`Your info: ${mask(t)}`, pat, anchor, t.length * 2 + 16, lead, negFollowDigit);
        done.add(key);
        this.items.push(item);
        pieces.push(`(?:${fullPat})`);
      } catch {
        // Ignore invalid pattern
      }
    }
    this.nameRx = pieces.length ? new RegExp(pieces.join("|"), "i") : null;
  }
}

function makeFinding(sev, cat, label, chain, line, off, prev, hist = false, extra = {}) {
  const d = { sev, cat, type: label, chain: [...chain], line, off, prev };
  if (hist) d.hist = true;
  return Object.assign(d, extra);
}

class Names {
  constructor(terms) {
    this.terms = terms;
    this.junk = new Map();
    this.ignore = new Set();
  }

  note(ign, name) {
    if (ign === "@name") {
      const idx = name.lastIndexOf("/");
      this.ignore.add(idx >= 0 ? name.slice(idx + 1) : name);
    } else if (ign === "@ext") {
      const ext = path.extname(name);
      if (ext) this.ignore.add("*" + ext);
    } else if (ign) {
      this.ignore.add(ign);
    }
  }

  check(chain, size) {
    const out = [];
    const name = chain[chain.length - 1].replace(/\\/g, "/");
    const low = name.toLowerCase();
    for (const [rx, sev, label, ign, valid] of FILE_RULES) {
      if (rx.test(low) && (!valid || valid(low))) {
        out.push(makeFinding(sev, "file", label, chain, null, null, "The file name matches a sensitive pattern"));
        this.note(ign, name);
        break;
      }
    }
    if (typeof size === "number") {
      if (size > GITHUB_HARD) {
        out.push(
          makeFinding("high", "repo", "Over GitHub's 100 MB limit", chain, null, null,
            `${Math.floor(size / 1048576)} MB. GitHub rejects files this large. Leave it out or use Git LFS.`)
        );
      } else if (size > GITHUB_WARN) {
        out.push(
          makeFinding("low", "repo", "Over GitHub's 50 MB warning size", chain, null, null,
            `${Math.floor(size / 1048576)} MB. GitHub warns about files this large.`)
        );
      }
    }
    const parts = name.split("/");
    for (let i = 0; i < parts.length - 1; i++) {
      const p = parts[i].toLowerCase();
      if (Object.prototype.hasOwnProperty.call(JUNK, p)) {
        const prefix = chain.slice(0, -1);
        const folder = parts.slice(0, i + 1).join("/");
        const key = JSON.stringify([prefix, folder]);
        const cur = this.junk.get(key) || { prefix, folder, count: 0 };
        cur.count += 1;
        this.junk.set(key, cur);
        if (p !== ".git") this.ignore.add(JUNK[p]);
        break;
      }
    }
    if (this.terms.nameRx) {
      const m = this.terms.nameRx.exec(name);
      if (m) {
        out.push(makeFinding("high", "custom", "Your info in the file name", chain, null, null, `Matched ${mask(m[0])}`));
      }
    }
    return out;
  }

  finish() {
    const out = [];
    for (const { prefix, folder, count } of this.junk.values()) {
      const chain = [...prefix, folder];
      const base = folder.slice(folder.lastIndexOf("/") + 1).toLowerCase();
      if (base === ".git") {
        out.push(
          makeFinding("medium", "repo", ".git folder included", chain, null, null,
            `Holds your full commit history, including anything you deleted later (${count} files)`,
            false, { isdir: true })
        );
      } else {
        out.push(
          makeFinding("low", "repo", "Folder that should not be uploaded", chain, null, null,
            `${count} files inside. It is generated or specific to your machine.`,
            false, { isdir: true })
        );
      }
    }
    this.junk.clear();
    return out;
  }
}

class Rec {
  constructor(chain, hist = false) {
    this.chain = chain;
    this.hist = hist;
    this.counts = new Map();
    this.more = new Map();
    this.dead = new Set();
    this.seen = new Set();
    this.total = 0;
    this.lineBase = 0;
    this.base = 0;
  }
}

function isUnsafeRegex(pat) {
  // Reject obvious nested quantifiers to guard against catastrophic backtracking
  return /\([^)]*[+*][^)]*\)[+*{]/.test(pat) || /([+*])\1/.test(pat);
}

function compileCustomRegexes(rawList) {
  const out = [];
  const seen = new Set();
  for (const raw of (rawList || []).slice(0, 12)) {
    const pat = String(raw || "").trim();
    if (!pat || pat.length > 120 || seen.has(pat) || isUnsafeRegex(pat)) continue;
    try {
      const rx = new RegExp(pat, "gi");
      seen.add(pat);
      out.push({ label: `Custom rule: ${pat.length > 28 ? pat.slice(0, 25) + "..." : pat}`, rx });
    } catch {
      // Ignore invalid regex patterns
    }
  }
  return out;
}

function normalizeExcludes(rawList) {
  const out = [];
  for (const raw of (rawList || []).slice(0, 40)) {
    const item = String(raw || "").trim().replace(/\\/g, "/");
    if (!item || item.length > 120) continue;
    if (item.startsWith("*.")) {
      out.push({ kind: "ext", val: item.slice(1).toLowerCase() });
    } else {
      const cleaned = item.replace(/^\/+|\/+$/g, "").toLowerCase();
      if (cleaned) out.push({ kind: "sub", val: cleaned });
    }
  }
  return out;
}

function isExcludedPath(relPath, excludes) {
  if (!excludes || !excludes.length) return false;
  const low = String(relPath || "").replace(/\\/g, "/").toLowerCase();
  for (const ex of excludes) {
    if (ex.kind === "ext" && low.endsWith(ex.val)) return true;
    if (ex.kind === "sub") {
      if (low === ex.val || low.startsWith(ex.val + "/") || low.includes("/" + ex.val + "/") || low.endsWith("/" + ex.val)) {
        return true;
      }
    }
  }
  return false;
}

class Acc {
  constructor(opts = {}) {
    this.terms = new Terms(opts.terms || []);
    this.customRegexes = compileCustomRegexes(opts.customRegex || []);
    this.excludes = normalizeExcludes(opts.exclude || []);
    this.names = new Names(this.terms);
    this.budget = opts.budget ?? NESTED_BUDGET;
    this.findings = [];
    this.skipped = [];
    this.manual = [];
    this.keys = new Set();
    this.files = 0;
    this.bytes = 0;
    this.entries = 0;
    this.truncated = false;
  }

  add(f) {
    if (this.findings.length >= MAX_FINDINGS) {
      this.truncated = true;
      return;
    }
    const k = `${f.type}\0${f.chain.join("\0")}\0${f.line}\0${f.off}\0${f.prev}`;
    if (this.keys.has(k)) return;
    this.keys.add(k);
    this.findings.push(f);
  }

  skip(chain, reason) {
    if (this.skipped.length < MAX_LIST) {
      this.skipped.push({ chain: [...chain], reason });
    }
  }

  review(chain, reason) {
    if (this.manual.length < MAX_LIST) {
      this.manual.push({ chain: [...chain], reason });
    }
  }

  finish() {
    for (const f of this.names.finish()) this.add(f);
  }
}

function extractStrings(buf, limit, base) {
  const parts = [];
  const starts = [];
  const offs = [];
  let n = 0;
  const max = Math.min(limit, buf.length);
  let i = 0;
  while (i < max) {
    const b = buf[i];
    // ASCII printable run (tab or 0x20..0x7e)
    if (b === 0x09 || (b >= 0x20 && b <= 0x7e)) {
      let j = i + 1;
      while (j < max) {
        const bj = buf[j];
        if (bj === 0x09 || (bj >= 0x20 && bj <= 0x7e)) j++;
        else break;
      }
      if (j - i >= 6) {
        starts.push(n);
        offs.push(i);
        const s = buf.toString("latin1", i, j);
        parts.push(s);
        n += s.length + 1;
        i = j;
        continue;
      }
    }
    // UTF-16LE printable ASCII run
    if (b >= 0x20 && b <= 0x7e && i + 1 < max && buf[i + 1] === 0x00) {
      let j = i;
      let chars = "";
      while (j + 1 < max && buf[j] >= 0x20 && buf[j] <= 0x7e && buf[j + 1] === 0x00) {
        chars += String.fromCharCode(buf[j]);
        j += 2;
      }
      if (chars.length >= 6) {
        starts.push(n);
        offs.push(i);
        parts.push(chars);
        n += chars.length + 1;
        i = j;
        continue;
      }
    }
    i++;
  }
  const text = parts.join("\n");
  const mapper = (p) => {
    let lo = 0;
    let hi = starts.length - 1;
    let idx = 0;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (starts[mid] <= p) {
        idx = mid;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    return base + (offs[idx] || 0) + (p - (starts[idx] || 0));
  };
  return { text, mapper };
}

function snippet(text, s, e, shown) {
  const lo = Math.max(0, s - 60);
  let a = text.lastIndexOf("\n", s - 1);
  if (a < lo) a = lo;
  else a += 1;
  let b = text.indexOf("\n", e);
  if (b === -1 || b > e + 60) b = Math.min(text.length, e + 60);
  const out = text.slice(a, s) + shown + text.slice(e, b);
  return out.replace(/\s+/g, " ").trim().replace(NONPRINT_RX, ".").slice(0, 200);
}

function countNewlines(text, start, end) {
  let c = 0;
  let idx = text.indexOf("\n", start);
  while (idx !== -1 && idx < end) {
    c++;
    idx = text.indexOf("\n", idx + 1);
  }
  return c;
}

function* iterRx(rule, text, limit) {
  const g = rule.group;
  rule.rx.lastIndex = 0;
  let m;
  while ((m = rule.rx.exec(text)) !== null) {
    if (m.index >= limit) return;
    const idxPair = m.indices ? m.indices[g] : null;
    if (idxPair && m[g] !== undefined) {
      yield [idxPair[0], idxPair[1], m[g]];
    }
    if (m[0].length === 0) rule.rx.lastIndex++;
  }
}

function* iterAnchored(rule, text, low, limit) {
  const g = rule.group;
  const n = text.length;
  const seen = new Set();
  for (const needle of rule.needles) {
    let i = low.indexOf(needle);
    while (i !== -1 && i < limit + rule.back) {
      const lo = i > rule.back ? i - rule.back : 0;
      const hi = i + rule.fwd < n ? i + rule.fwd : n;
      const slice = text.slice(lo, hi);
      rule.rx.lastIndex = 0;
      let m;
      while ((m = rule.rx.exec(slice)) !== null) {
        const st = lo + m.index;
        if (st >= limit) break;
        if (!seen.has(st)) {
          seen.add(st);
          const idxPair = m.indices ? m.indices[g] : null;
          if (idxPair && m[g] !== undefined) {
            yield [lo + idxPair[0], lo + idxPair[1], m[g]];
          }
        }
        if (m[0].length === 0) rule.rx.lastIndex++;
      }
      i = low.indexOf(needle, i + 1);
    }
  }
}

function numericHits(text, limit, rec) {
  const rules = NUM_RULES.filter((r) => !rec.dead.has(r.label));
  const out = new Map();
  if (!rules.length) return out;
  const n = text.length;
  const seen = new Set();
  NUMRUN.lastIndex = 0;
  let m;
  while ((m = NUMRUN.exec(text)) !== null) {
    const s = m.index;
    const e = s + m[0].length;
    if (s >= limit) break;
    const c = m[0];
    for (const r of rules) {
      if (!r.num(c, text, s, e)) continue;
      const lo = s > 12 ? s - 12 : 0;
      const hi = Math.min(n, e + r.fwd);
      const slice = text.slice(lo, hi);
      r.rx.lastIndex = 0;
      let mm;
      while ((mm = r.rx.exec(slice)) !== null) {
        const st = lo + mm.index;
        const key = `${r.label}\0${st}`;
        if (st >= limit || seen.has(key)) {
          if (mm[0].length === 0) r.rx.lastIndex++;
          continue;
        }
        seen.add(key);
        const idxPair = mm.indices ? mm.indices[r.group] : null;
        if (idxPair && mm[r.group] !== undefined) {
          let arr = out.get(r);
          if (!arr) {
            arr = [];
            out.set(r, arr);
          }
          arr.push([lo + idxPair[0], lo + idxPair[1], mm[r.group]]);
        }
        if (mm[0].length === 0) r.rx.lastIndex++;
      }
    }
    if (m[0].length === 0) NUMRUN.lastIndex++;
  }
  return out;
}

function bump(rec, label, sev, cat) {
  const cur = rec.more.get(label);
  rec.more.set(label, [(cur ? cur[0] : 0) + 1, sev, cat]);
}

function flushMore(acc, rec) {
  for (const [label, [n, sev, cat]] of rec.more.entries()) {
    acc.add(makeFinding(sev, cat, label, rec.chain, null, null, `${n} more of this type in this file, not listed`, rec.hist));
  }
  rec.more.clear();
}

function scanText(acc, rec, text, limit, mapper = null, onlyNew = false) {
  const low = text.toLowerCase();
  const hits = [];
  const claimed = { secret: [], personal: [] };
  const nums = numericHits(text, limit, rec);

  for (const r of RULES) {
    if (rec.dead.has(r.label)) continue;
    let it;
    if (r.num !== null) {
      it = nums.get(r) || [];
    } else if (r.finder) {
      if (r.needles.length && !r.needles.some((n) => low.includes(n))) continue;
      it = r.finder(text, limit);
    } else if (r.needles.length) {
      it = iterAnchored(r, text, low, limit);
    } else {
      it = iterRx(r, text, limit);
    }
    const spans = claimed[r.cat];
    for (const [s, e, val] of it) {
      if (r.edge && !r.edge(text, s, e, rec)) continue;
      let sev = r.sev;
      if (r.check) {
        const res = r.check(val);
        if (!res) continue;
        if (typeof res === "string") sev = res;
      }
      if (spans && spans.some(([cs, ce]) => s < ce && e > cs)) continue;
      const shown = r.mask ? mask(val) : val;
      const seenKey = `${r.label}\0${shown}`;
      if (onlyNew && rec.seen.has(seenKey)) continue;
      const n = (rec.counts.get(r.label) || 0) + 1;
      rec.counts.set(r.label, n);
      if (n > PER_TYPE * 40) {
        rec.dead.add(r.label);
        break;
      }
      if (n > PER_TYPE || rec.total >= PER_FILE) {
        bump(rec, r.label, sev, r.cat);
        continue;
      }
      rec.total += 1;
      rec.seen.add(seenKey);
      if (spans) spans.push([s, e]);
      hits.push([s, e, r.label, sev, r.cat, shown]);
    }
  }

  for (const t of acc.terms.items) {
    const label = t.label;
    for (const [s, e] of t.hits(text, low, limit)) {
      const shown = mask(text.slice(s, e));
      const seenKey = `${label}\0${shown}`;
      if (onlyNew && rec.seen.has(seenKey)) continue;
      const n = (rec.counts.get(label) || 0) + 1;
      rec.counts.set(label, n);
      if (n > PER_TYPE * 40) break;
      if (n > PER_TYPE || rec.total >= PER_FILE) {
        bump(rec, label, "high", "custom");
        continue;
      }
      rec.total += 1;
      rec.seen.add(seenKey);
      hits.push([s, e, label, "high", "custom", shown]);
    }
  }

  for (const cr of acc.customRegexes) {
    const label = cr.label;
    cr.rx.lastIndex = 0;
    let cm;
    while ((cm = cr.rx.exec(text)) !== null) {
      const s = cm.index;
      if (s >= limit) break;
      const len = cm[0].length;
      if (len === 0) {
        cr.rx.lastIndex += 1;
        continue;
      }
      const e = s + len;
      const shown = mask(cm[0]);
      const seenKey = `${label}\0${shown}`;
      if (onlyNew && rec.seen.has(seenKey)) continue;
      const n = (rec.counts.get(label) || 0) + 1;
      rec.counts.set(label, n);
      if (n > PER_TYPE * 40) break;
      if (n > PER_TYPE || rec.total >= PER_FILE) {
        bump(rec, label, "high", "custom");
        continue;
      }
      rec.total += 1;
      rec.seen.add(seenKey);
      hits.push([s, e, label, "high", "custom", shown]);
    }
  }

  hits.sort((a, b) => a[0] - b[0]);
  let pos = 0;
  let line = rec.lineBase + 1;
  for (const [s, e, label, sev, cat, shown] of hits) {
    let ln = null;
    let off = null;
    if (mapper === null) {
      line += countNewlines(text, pos, s);
      pos = s;
      ln = line;
    } else {
      off = mapper(s);
    }
    acc.add(makeFinding(sev, cat, label, rec.chain, ln, off, snippet(text, s, e, shown), rec.hist));
  }
  if (mapper === null) {
    rec.lineBase += countNewlines(text, 0, Math.min(limit, text.length));
  }
}

function sniff(buf) {
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && ((buf[2] === 3 && buf[3] === 4) || (buf[2] === 5 && buf[3] === 6))) {
    return "zip";
  }
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) return "gz";
  if (buf.length >= 4 && buf[0] === 0x42 && buf[1] === 0x5a && buf[2] === 0x68 && buf[3] >= 0x31 && buf[3] <= 0x39) {
    return "bz2";
  }
  if (buf.length >= 6 && buf[0] === 0xfd && buf[1] === 0x37 && buf[2] === 0x7a && buf[3] === 0x58 && buf[4] === 0x5a && buf[5] === 0x00) {
    return "xz";
  }
  if (buf.length >= 262 && buf.toString("ascii", 257, 262) === "ustar") return "tar";
  if (buf.length >= 5 && buf.toString("ascii", 0, 5) === "%PDF-") return "pdf";
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return "jpeg";
  return null;
}

function tiffGps(t) {
  if (t.length < 8) return null;
  const sig = t.toString("ascii", 0, 2);
  if (sig !== "II" && sig !== "MM") return null;
  const le = sig === "II";
  const u16 = (off) => (le ? t.readUInt16LE(off) : t.readUInt16BE(off));
  const u32 = (off) => (le ? t.readUInt32LE(off) : t.readUInt32BE(off));
  try {
    const ifd = u32(4);
    const count = u16(ifd);
    let gps = null;
    for (let k = 0; k < count; k++) {
      const o = ifd + 2 + 12 * k;
      if (o + 12 > t.length) break;
      if (u16(o) === 0x8825) {
        gps = u32(o + 8);
        break;
      }
    }
    if (gps === null) return null;
    const gcount = u16(gps);
    const vals = {};
    for (let k = 0; k < gcount; k++) {
      const o = gps + 2 + 12 * k;
      if (o + 12 > t.length) break;
      const tag = u16(o);
      if (tag === 1 || tag === 3) {
        vals[tag] = t.toString("ascii", o + 8, o + 9);
      } else if (tag === 2 || tag === 4) {
        const p = u32(o + 8);
        if (p + 24 > t.length) continue;
        const d = [];
        for (let j = 0; j < 3; j++) {
          const num = u32(p + 8 * j);
          const den = Math.max(u32(p + 8 * j + 4), 1);
          d.push(num / den);
        }
        vals[tag] = d[0] + d[1] / 60 + d[2] / 3600;
      }
    }
    if (2 in vals && 4 in vals) {
      return [vals[2] * (vals[1] === "S" ? -1 : 1), vals[4] * (vals[3] === "W" ? -1 : 1)];
    }
  } catch {
    return null;
  }
  return null;
}

function jpegGps(buf) {
  let i = 2;
  const n = buf.length;
  while (i + 4 <= n && buf[i] === 0xff) {
    const mk = buf[i + 1];
    if (mk === 0xda || mk === 0xd9) return null;
    const ln = (buf[i + 2] << 8) | buf[i + 3];
    if (ln < 2) return null;
    if (mk === 0xe1 && buf.toString("ascii", i + 4, i + 10) === "Exif\x00\x00") {
      return tiffGps(buf.subarray(i + 10, Math.min(n, i + 2 + ln)));
    }
    i += 2 + ln;
  }
  return null;
}

function safeInflate(data, cap = 64 * 1024 * 1024) {
  try {
    return zlib.inflateSync(data, { maxOutputLength: cap });
  } catch {
    return null;
  }
}

function pdfText(s) {
  if (!s.includes("(")) return "";
  const merged = s.replace(PDF_KERN_RX, "");
  const parts = [];
  PDF_STR_RX.lastIndex = 0;
  let m;
  while ((m = PDF_STR_RX.exec(merged)) !== null) {
    parts.push(m[1].replace(PDF_ESC_RX, "$1"));
  }
  return parts.join("\n");
}

function scanPdf(acc, chain, data) {
  const head = data.subarray(0, 4096).toString("latin1");
  const tail = data.subarray(Math.max(0, data.length - 4096)).toString("latin1");
  if (head.includes("/Encrypt") || tail.includes("/Encrypt")) {
    acc.review(chain, "Encrypted PDF. Its text cannot be read automatically.");
    return;
  }
  const raw = data.toString("latin1");
  const parts = [];
  let total = 0;
  let pos = 0;
  let images = 0;
  while (true) {
    const i = raw.indexOf("stream", pos);
    if (i < 0) break;
    pos = i + 6;
    if (raw.slice(Math.max(0, i - 3), i) === "end") continue;
    let j = i + 6;
    if (raw[j] === "\r" && raw[j + 1] === "\n") j += 2;
    else if (raw[j] === "\n" || raw[j] === "\r") j += 1;
    else continue;
    const k = raw.indexOf("endstream", j);
    if (k < 0) break;
    pos = k + 9;
    const o = raw.lastIndexOf("obj", Math.max(0, i - 3000));
    const hdr = raw.slice(o >= 0 && o < i ? o : Math.max(0, i - 400), i);
    if (hdr.includes("/Image")) {
      images++;
      continue;
    }
    if (!hdr.includes("FlateDecode")) continue;
    const inflated = safeInflate(data.subarray(j, k), 32 * 1024 * 1024);
    if (!inflated) continue;
    const t = pdfText(inflated.toString("latin1"));
    if (t) {
      parts.push(t);
      total += t.length;
      if (total > 64 * 1024 * 1024) break;
    }
  }
  if (parts.length) {
    const text = parts.join("\n");
    const rec = new Rec(chain);
    scanText(acc, rec, text, text.length + 1, () => null);
    flushMore(acc, rec);
  }
  if (images) {
    acc.review(chain, `PDF with ${images} picture${images === 1 ? "" : "s"}. Text inside pictures (scanned pages, ID photos) cannot be read automatically.`);
  } else if (!parts.length) {
    acc.review(chain, "PDF without readable text (special fonts or scanned pages).");
  }
}

function scanGitLoose(acc, chain, buf) {
  const out = safeInflate(buf, 64 * 1024 * 1024);
  if (!out) return false;
  const nul = out.indexOf(0);
  if (nul < 0) return false;
  const hdr = out.subarray(0, nul).toString("ascii").split(" ")[0];
  if (hdr === "tree") return true;
  const body = out.subarray(nul + 1);
  scanBufferContent(acc, new Rec(chain, true), body);
  return true;
}

function scanGitPack(acc, chain, data) {
  if (data.length < 32 || data.toString("ascii", 0, 4) !== "PACK") return false;
  const count = data.readUInt32BE(8);
  const n = data.length;
  let pos = 12;
  const rec = new Rec(chain, true);
  const parts = [];
  let size = 0;

  for (let obj = 0; obj < count; obj++) {
    if (pos >= n - 20) break;
    let c = data[pos++];
    const typ = (c >> 4) & 7;
    while ((c & 0x80) !== 0 && pos < n) c = data[pos++];
    if (typ === 6) {
      c = data[pos++];
      while ((c & 0x80) !== 0 && pos < n) c = data[pos++];
    } else if (typ === 7) {
      pos += 20;
    }
    let res;
    try {
      res = zlib.inflateSync(data.subarray(pos), { info: true, maxOutputLength: 128 * 1024 * 1024 });
    } catch {
      break;
    }
    const consumed = res.engine?.bytesWritten || 0;
    if (!consumed) break;
    pos += consumed;
    if (typ === 2) continue;
    const bodyBuf = res.buffer;
    const hasNull = bodyBuf.subarray(0, Math.min(8192, bodyBuf.length)).includes(0);
    const bodyText = hasNull ? extractStrings(bodyBuf, bodyBuf.length, 0).text : bnToAscii(bodyBuf.toString("utf8"));
    if (bodyText) {
      parts.push(bodyText);
      size += bodyText.length;
    }
    if (size >= 4 * 1024 * 1024) {
      const joined = parts.join("\n");
      scanText(acc, rec, joined, joined.length + 1, () => null);
      parts.length = 0;
      size = 0;
    }
  }
  if (parts.length) {
    const joined = parts.join("\n");
    scanText(acc, rec, joined, joined.length + 1, () => null);
  }
  flushMore(acc, rec);
  return true;
}

function scanBufferContent(acc, rec, rawBuf) {
  let buf = rawBuf;
  if (buf.length >= 2 && ((buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff))) {
    try {
      const dec = buf[0] === 0xff ? new TextDecoder("utf-16le") : new TextDecoder("utf-16be");
      buf = Buffer.from(dec.decode(buf), "utf8");
    } catch {
      // keep raw
    }
  }
  const binary = buf.subarray(0, Math.min(8192, buf.length)).includes(0);
  if (buf.length <= CHUNK) {
    if (binary) {
      const { text, mapper } = extractStrings(buf, buf.length, 0);
      if (text) scanText(acc, rec, text, text.length + 1, mapper);
    } else {
      const text = bnToAscii(buf.toString("utf8"));
      scanText(acc, rec, text, text.length + 1, null);
    }
    flushMore(acc, rec);
    if (!binary && OFFICE_RX.test(rec.chain[rec.chain.length - 1].toLowerCase().replace(/\\/g, "/"))) {
      const stripped = bnToAscii(buf.toString("utf8")).replace(TAGS_RX, "");
      scanText(acc, rec, stripped, stripped.length + 1, () => null, true);
      flushMore(acc, rec);
    }
    return;
  }

  let offset = 0;
  while (offset < buf.length) {
    const end = Math.min(buf.length, offset + CHUNK);
    const final = end === buf.length;
    const chunk = buf.subarray(offset, end);
    let limit = final ? chunk.length : Math.max(1, chunk.length - OVERLAP);
    if (binary) {
      if (!final) {
        let p = limit;
        while (p < chunk.length && (chunk[p] === 0 || chunk[p] === 9 || (chunk[p] >= 0x20 && chunk[p] <= 0x7e))) p++;
        limit = p;
      }
      const { text, mapper } = extractStrings(chunk, limit, offset);
      if (text) scanText(acc, rec, text, text.length + 1, mapper);
    } else {
      const text = bnToAscii(chunk.toString("utf8"));
      const charLimit = final ? text.length + 1 : Math.max(1, text.length - OVERLAP);
      scanText(acc, rec, text, charLimit, null);
    }
    if (final) break;
    offset += limit;
    if (offset >= acc.budget) {
      acc.skip(rec.chain, "size budget reached, rest of this file not read (zip-bomb protection)");
      break;
    }
  }
  flushMore(acc, rec);
}

function decodeReason(err) {
  const msg = String(err?.message || err || "");
  if (/encrypted/i.test(msg)) return "password-protected, cannot be read";
  if (/maxOutputLength|output length/i.test(msg)) return "too large after decompression (zip-bomb protection)";
  if (/invalid|corrupt|bad|unexpected end|truncat|crc/i.test(msg)) return "damaged or truncated data";
  if (err?.code) return `cannot read: ${err.code}`;
  return `unreadable (${msg || "error"})`;
}

function readStreamWithLimit(stream, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    stream.on("data", (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > limit) {
        settled = true;
        stream.destroy();
        reject(new Error("size budget reached"));
        return;
      }
      chunks.push(chunk);
    });
    stream.on("end", () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks, total));
    });
    stream.on("error", (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

async function scanNestedZip(acc, buf, chain, depth, job) {
  return new Promise((resolve) => {
    yauzl.fromBuffer(buf, { lazyEntries: true, autoClose: true }, (err, zf) => {
      if (err || !zf) return resolve(false);
      let done = false;
      const finish = (ok) => {
        if (done) return;
        done = true;
        resolve(ok);
      };
      zf.on("error", () => finish(false));
      zf.on("end", () => finish(true));
      zf.on("entry", (entry) => {
        if (job.cancel) {
          zf.close();
          return finish(true);
        }
        const name = entry.fileName;
        if (/\/$/.test(name)) {
          zf.readEntry();
          return;
        }
        if (acc.entries >= MAX_ENTRIES) {
          acc.skip(chain, `entry limit reached (${MAX_ENTRIES})`);
          zf.close();
          return finish(true);
        }
        acc.entries += 1;
        const sub = [...chain, name];
        if ((entry.generalPurposeBitFlag & 1) !== 0) {
          for (const f of acc.names.check(sub, entry.uncompressedSize)) acc.add(f);
          acc.skip(sub, "password-protected, cannot be read");
          zf.readEntry();
          return;
        }
        if (acc.bytes >= acc.budget) {
          acc.skip(sub, "size budget reached, not read (zip-bomb protection)");
          zf.readEntry();
          return;
        }
        zf.openReadStream(entry, async (sErr, stream) => {
          if (sErr || !stream) {
            acc.skip(sub, decodeReason(sErr));
            zf.readEntry();
            return;
          }
          try {
            const data = await readStreamWithLimit(stream, Math.min(NESTED_INFLATE_CAP, Math.max(1024, acc.budget - acc.bytes)));
            await scanMemberBuffer(acc, data, entry.uncompressedSize, sub, depth + 1, true, job);
          } catch (e) {
            acc.skip(sub, decodeReason(e));
          }
          zf.readEntry();
        });
      });
      zf.readEntry();
    });
  });
}

async function scanNestedTar(acc, buf, chain, depth, job) {
  return new Promise((resolve) => {
    const extract = tar.extract();
    let any = false;
    extract.on("entry", async (header, stream, next) => {
      any = true;
      if (job.cancel) {
        stream.resume();
        return next();
      }
      if (header.type === "directory") {
        stream.resume();
        return next();
      }
      const sub = [...chain, header.name];
      if (header.type !== "file") {
        acc.skip(sub, "link or device entry, not read");
        stream.resume();
        return next();
      }
      if (acc.entries >= MAX_ENTRIES) {
        acc.skip(chain, `entry limit reached (${MAX_ENTRIES})`);
        stream.resume();
        return next();
      }
      acc.entries += 1;
      try {
        const data = await readStreamWithLimit(stream, Math.min(NESTED_INFLATE_CAP, Math.max(1024, acc.budget - acc.bytes)));
        await scanMemberBuffer(acc, data, header.size, sub, depth + 1, true, job);
      } catch (e) {
        acc.skip(sub, decodeReason(e));
      }
      next();
    });
    extract.on("finish", () => resolve(any));
    extract.on("error", () => resolve(false));
    Readable.from([buf]).pipe(extract);
  });
}

async function openNested(acc, buf, kind, chain, depth, job) {
  if (kind === "zip") {
    return scanNestedZip(acc, buf, chain, depth, job);
  }
  if (kind === "tar") {
    return scanNestedTar(acc, buf, chain, depth, job);
  }
  if (kind === "gz") {
    let inflated;
    try {
      inflated = zlib.gunzipSync(buf, { maxOutputLength: NESTED_INFLATE_CAP });
    } catch (e) {
      acc.skip(chain, decodeReason(e));
      return true;
    }
    if (sniff(inflated.subarray(0, 600)) === "tar") {
      if (await scanNestedTar(acc, inflated, chain, depth, job)) return true;
    }
    const leaf = chain[chain.length - 1];
    const inner = leaf.toLowerCase().endsWith(".gz") && leaf.length > 3 ? leaf.slice(0, -3) : `${leaf}~content`;
    await scanMemberBuffer(acc, inflated, inflated.length, [...chain, inner], depth + 1, true, job);
    return true;
  }
  if (kind === "bz2" || kind === "xz") {
    acc.skip(chain, `${kind} archive decompression is not available here, scanned as raw data only`);
    return false;
  }
  return false;
}

async function scanMemberBuffer(acc, buf, size, chain, depth, check, job) {
  if (acc.bytes >= acc.budget) {
    acc.skip(chain, "size budget reached, not read (zip-bomb protection)");
    return;
  }
  if (check) {
    for (const f of acc.names.check(chain, size)) acc.add(f);
  }
  acc.files += 1;
  if (!buf.length) return;
  acc.bytes += buf.length;

  const name = chain[chain.length - 1].replace(/\\/g, "/");
  const ext = path.extname(name.toLowerCase());
  const kind = sniff(buf.subarray(0, 600));

  if (kind && ARCHIVES.has(kind)) {
    if (depth >= MAX_DEPTH) {
      acc.skip(chain, "archive nested too deep, scanned as raw data only");
    } else if (await openNested(acc, buf, kind, chain, depth, job)) {
      return;
    }
  }
  if (GIT_LOOSE_RX.test(name)) {
    if (scanGitLoose(acc, chain, buf)) return;
  } else if (GIT_PACK_RX.test(name)) {
    if (buf.length <= PACK_CAP && scanGitPack(acc, chain, buf)) return;
  }
  if (kind === "pdf") {
    if (buf.length <= PDF_CAP) scanPdf(acc, chain, buf);
  }
  if (kind === "jpeg") {
    const gps = jpegGps(buf);
    if (gps) {
      acc.add(
        makeFinding("high", "personal", "GPS location inside photo", chain, null, null,
          `The photo records where it was taken (about ${gps[0].toFixed(1)}, ${gps[1].toFixed(1)})`)
      );
    }
  }
  if (IMAGE_EXT.has(ext) || kind === "jpeg") {
    acc.review(chain, "Picture. Text inside images (screenshots, ID photos) cannot be read automatically.");
  }
  scanBufferContent(acc, new Rec(chain), buf);
}

function resolveReal(job, chain, isdir = false) {
  if (job.kind === "folder") {
    return chain.length === 1 ? path.join(job.root, ...chain[0].split("/")) : null;
  }
  if (chain.length !== 1) return null;
  const parts = chain[0].split("/");
  const size = job.sizes.get(chain[0]);
  for (const base of job.bases) {
    for (const sub of [parts, parts.slice(1)]) {
      if (!sub.length) continue;
      const cand = path.join(base, ...sub);
      try {
        const st = fs.statSync(cand);
        if (isdir ? st.isDirectory() : st.isFile() && (size === undefined || st.size === size)) {
          return cand;
        }
      } catch {
        // not present
      }
    }
  }
  return null;
}

function describeFile(job, chain, isdir = false, hist = false) {
  const fullPath = chain.join("!/");
  const real = resolveReal(job, chain, isdir);
  const outer = !real && chain.length > 1 ? resolveReal(job, [chain[0]], false) : null;
  const fid = job.register(chain, isdir, real, outer);
  const leaf = chain[chain.length - 1].replace(/\\/g, "/").replace(/\/+$/, "");
  const slashIdx = leaf.lastIndexOf("/");
  const name = slashIdx >= 0 ? leaf.slice(slashIdx + 1) : leaf;
  const folder = fullPath.slice(0, Math.max(0, fullPath.length - name.length)).replace(/\/+$/, "");
  let full;
  let where;
  if (real) {
    full = real;
    where = "disk";
  } else if (outer) {
    full = `${outer}!/${chain.slice(1).join("!/")}`;
    where = "nested";
  } else {
    full = `${job.uploaded ? job.label : job.root}!/${fullPath}`;
    where = job.uploaded ? "upload" : chain.length === 1 ? "zip" : "nested";
  }
  const canReveal = Boolean(real || outer) || job.kind === "folder" || !job.uploaded;
  return {
    id: fid,
    path: fullPath,
    name: name || leaf,
    dir: folder,
    full,
    where,
    real: Boolean(real),
    can_open: !isdir && !hist,
    can_reveal: canReveal,
  };
}

function buildResult(job, acc, elapsed) {
  acc.finish();
  const findings = [...acc.findings].sort((a, b) => {
    const sd = SEV_ORDER[a.sev] - SEV_ORDER[b.sev];
    if (sd !== 0) return sd;
    const pa = a.chain.join("!/");
    const pb = b.chain.join("!/");
    if (pa !== pb) return pa < pb ? -1 : 1;
    const ld = (a.line || 0) - (b.line || 0);
    if (ld !== 0) return ld;
    return (a.off || 0) - (b.off || 0);
  });

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  const cats = {};
  const groups = new Map();
  let vendorFound = 0;

  for (const f of findings) {
    const key = f.chain.join("\0");
    let g = groups.get(key);
    if (!g) {
      const vend = !f.isdir && VENDOR_RX.test(f.chain.join("/").replace(/\\/g, "/"));
      g = { chain: f.chain, items: [], total: 0, top: f.sev, hist: false, dir: false, vendor: vend };
      groups.set(key, g);
    }
    if (g.vendor) {
      vendorFound += 1;
    } else {
      counts[f.sev] += 1;
      cats[f.cat] = (cats[f.cat] || 0) + 1;
    }
    g.total += 1;
    if (g.items.length < MAX_ITEMS) {
      g.items.push({ sev: f.sev, cat: f.cat, type: f.type, line: f.line, off: f.off, prev: f.prev });
    }
    g.hist = g.hist || Boolean(f.hist);
    g.dir = g.dir || Boolean(f.isdir);
  }

  const files = [];
  const vendor = [];
  for (const g of groups.values()) {
    const d = describeFile(job, g.chain, g.dir, g.hist);
    Object.assign(d, {
      top: g.top,
      items: g.items,
      more: g.total - g.items.length,
      hist: g.hist,
      isdir: g.dir,
    });
    if (g.vendor) vendor.push(d);
    else files.push(d);
  }
  const sortCards = (a, b) => {
    const sd = SEV_ORDER[a.top] - SEV_ORDER[b.top];
    if (sd !== 0) return sd;
    const pa = a.path.toLowerCase();
    const pb = b.path.toLowerCase();
    return pa < pb ? -1 : pa > pb ? 1 : 0;
  };
  files.sort(sortCards);
  vendor.sort(sortCards);

  const manualOut = acc.manual.slice(0, MAX_LIST).map((x) => {
    const d = describeFile(job, x.chain);
    return { id: d.id, path: d.path, full: d.full, reason: x.reason, can_open: d.can_open };
  });
  const skippedOut = acc.skipped.slice(0, MAX_LIST).map((x) => ({
    path: x.chain.join("!/"),
    reason: x.reason,
  }));

  const summary = {
    label: job.label,
    kind: job.kind,
    files: acc.files,
    entries: acc.entries,
    bytes: acc.bytes,
    elapsed: Number(elapsed.toFixed(1)),
    counts,
    cats,
    flagged: files.length,
    vendor_files: vendor.length,
    vendor_findings: vendorFound,
    skipped: acc.skipped.length,
    manual: acc.manual.length,
    truncated: acc.truncated,
  };

  return {
    summary,
    files,
    vendor: vendor.slice(0, MAX_VENDOR),
    skipped: skippedOut,
    manual: manualOut,
    ignore: [...acc.names.ignore].sort(),
  };
}

export class ScanJob {
  constructor(id, kind, root, label, uploaded, terms, source, opts = {}) {
    this.id = id;
    this.kind = kind;
    this.root = root;
    this.label = label;
    this.uploaded = uploaded;
    this.terms = terms || [];
    this.customRegex = opts.customRegex || [];
    this.exclude = opts.exclude || [];
    this.state = "queued";
    this.phase = "Starting";
    this.error = null;
    this.total = 0;
    this.done = 0;
    this.bytesTotal = 0;
    this.bytesDone = 0;
    this.found = 0;
    this.result = null;
    this.cancel = false;
    this.files = [];
    this.fidx = new Map();
    this.sizes = new Map();
    this.started = Date.now();
    this.bases = [];
    if (kind === "zip") {
      const cands = [source];
      if (!uploaded) {
        const zdir = path.dirname(root);
        const stem = path.basename(root, path.extname(root));
        cands.push(zdir, path.join(zdir, stem));
      }
      for (const b of cands) {
        if (!b) continue;
        try {
          if (fs.statSync(b).isDirectory()) this.bases.push(b);
        } catch {
          // ignore
        }
      }
    }
  }

  snapshot() {
    return {
      state: this.state,
      phase: this.phase,
      total: this.total,
      done: this.done,
      bytes_total: this.bytesTotal,
      bytes_done: this.bytesDone,
      found: this.found,
      elapsed: Number(((Date.now() - this.started) / 1000).toFixed(1)),
      error: this.error,
    };
  }

  register(chain, isdir = false, real = null, outer = null) {
    const key = chain.join("\0");
    let fid = this.fidx.get(key);
    if (fid === undefined) {
      fid = this.files.length;
      this.fidx.set(key, fid);
      this.files.push({ chain: [...chain], isdir, real, outer });
    }
    return fid;
  }
}

export function isValidZipFile(filePath) {
  return new Promise((resolve) => {
    yauzl.open(filePath, { lazyEntries: true, autoClose: true }, (err, zf) => {
      if (err || !zf) return resolve(false);
      zf.close();
      resolve(true);
    });
  });
}

async function scanZipJob(job, acc) {
  const entries = [];
  await new Promise((resolve, reject) => {
    yauzl.open(job.root, { lazyEntries: true, autoClose: true }, (err, zf) => {
      if (err || !zf) return reject(err || new Error("That zip is damaged and could not be opened."));
      let total = 0;
      let stopped = false;
      zf.on("error", (e) => {
        if (!stopped) {
          stopped = true;
          reject(e);
        }
      });
      zf.on("end", () => {
        if (!stopped) resolve();
      });
      zf.on("entry", (entry) => {
        if (job.cancel) {
          stopped = true;
          zf.close();
          return resolve();
        }
        const name = entry.fileName;
        if (/\/$/.test(name)) {
          zf.readEntry();
          return;
        }
        if (acc.entries >= MAX_ENTRIES) {
          acc.skip(["(rest of the zip)"], `entry limit reached (${MAX_ENTRIES})`);
          stopped = true;
          zf.close();
          return resolve();
        }
        if (total > MAX_TOTAL) {
          acc.skip(["(rest of the zip)"], `size budget reached (${Math.floor(MAX_TOTAL / 1024 ** 3)} GB), remaining files not read`);
          stopped = true;
          zf.close();
          return resolve();
        }
        acc.entries += 1;
        total += entry.uncompressedSize;
        job.sizes.set(name, entry.uncompressedSize);
        const chain = [name];
        if (isExcludedPath(name, acc.excludes)) {
          acc.skip(chain, "excluded by path filter");
          zf.readEntry();
          return;
        }
        for (const f of acc.names.check(chain, entry.uncompressedSize)) acc.add(f);
        if ((entry.generalPurposeBitFlag & 1) !== 0) {
          acc.skip(chain, "password-protected, cannot be read");
          zf.readEntry();
          return;
        }
        entries.push({ entry, size: entry.uncompressedSize });
        zf.readEntry();
      });
      zf.readEntry();
    });
  });

  if (job.cancel) return;
  job.total = entries.length;
  job.bytesTotal = entries.reduce((sum, e) => sum + e.size, 0);
  job.phase = "Scanning";

  // Second pass to stream each entry
  await new Promise((resolve, reject) => {
    yauzl.open(job.root, { lazyEntries: true, autoClose: true }, (err, zf) => {
      if (err || !zf) return reject(err || new Error("That zip is damaged and could not be opened."));
      let stopped = false;
      zf.on("error", (e) => {
        if (!stopped) {
          stopped = true;
          reject(e);
        }
      });
      zf.on("end", () => {
        if (!stopped) resolve();
      });
      zf.on("entry", (entry) => {
        if (job.cancel) {
          stopped = true;
          zf.close();
          return resolve();
        }
        const name = entry.fileName;
        if (/\/$/.test(name) || (entry.generalPurposeBitFlag & 1) !== 0 || isExcludedPath(name, acc.excludes)) {
          zf.readEntry();
          return;
        }
        zf.openReadStream(entry, async (sErr, stream) => {
          if (sErr || !stream) {
            acc.skip([name], decodeReason(sErr));
          } else {
            try {
              const limit = Math.min(READ_CAP, Math.max(1024 * 1024, acc.budget - acc.bytes));
              const buf = await readStreamWithLimit(stream, limit);
              await scanMemberBuffer(acc, buf, entry.uncompressedSize, [name], 0, false, job);
            } catch (e) {
              acc.skip([name], decodeReason(e));
            }
          }
          job.done += 1;
          job.bytesDone += entry.uncompressedSize;
          job.found = acc.findings.length;
          zf.readEntry();
        });
      });
      zf.readEntry();
    });
  });
}

async function scanFolderJob(job, acc) {
  const entries = [];
  let total = 0;
  const stack = [""];
  while (stack.length) {
    if (job.cancel) return;
    const rel = stack.pop();
    const dir = rel ? path.join(job.root, ...rel.split("/")) : job.root;
    let dirents;
    try {
      dirents = await fsp.readdir(dir, { withFileTypes: true });
    } catch (e) {
      acc.skip([rel || "."], `cannot open folder: ${e.code || e.message}`);
      continue;
    }
    for (const en of dirents) {
      const r = rel ? `${rel}/${en.name}` : en.name;
      const full = path.join(job.root, ...r.split("/"));
      try {
        if (en.isSymbolicLink()) {
          acc.skip([r], "symbolic link, not followed");
          continue;
        }
        if (en.isDirectory()) {
          if ((r.match(/\//g) || []).length < 80) stack.push(r);
          else acc.skip([r], "folder nested too deep");
          continue;
        }
        if (!en.isFile()) {
          acc.skip([r], "not a regular file");
          continue;
        }
        const st = await fsp.stat(full);
        if (acc.entries >= MAX_ENTRIES || total > MAX_TOTAL) {
          acc.skip(["(rest of the folder)"], "size or file-count limit reached, remaining files not read");
          break;
        }
        if (isExcludedPath(r, acc.excludes)) {
          acc.skip([r], "excluded by path filter");
          continue;
        }
        acc.entries += 1;
        total += st.size;
        for (const f of acc.names.check([r], st.size)) acc.add(f);
        entries.push({ rel: r, full, size: st.size });
      } catch (e) {
        acc.skip([r], `cannot read: ${e.code || e.message}`);
      }
    }
  }

  job.total = entries.length;
  job.bytesTotal = total;
  job.phase = "Scanning";

  for (const item of entries) {
    if (job.cancel) return;
    try {
      if (item.size > READ_CAP) {
        acc.skip([item.rel], "larger than 1 GB read limit, skipped");
      } else {
        const buf = await fsp.readFile(item.full);
        await scanMemberBuffer(acc, buf, item.size, [item.rel], 0, false, job);
      }
    } catch (e) {
      acc.skip([item.rel], decodeReason(e));
    }
    job.done += 1;
    job.bytesDone += item.size;
    job.found = acc.findings.length;
    // Yield to the event loop between files so progress polling remains responsive
    if (job.done % 20 === 0) {
      await new Promise((r) => setImmediate(r));
    }
  }
}

export async function runScanJob(job) {
  const t0 = Date.now();
  try {
    job.state = "running";
    job.phase = "Listing files";
    const acc = new Acc({
      terms: job.terms,
      customRegex: job.customRegex,
      exclude: job.exclude,
      budget: NESTED_BUDGET,
    });
    if (job.kind === "zip") {
      await scanZipJob(job, acc);
    } else {
      await scanFolderJob(job, acc);
    }
    if (job.cancel) {
      job.state = "cancelled";
      return;
    }
    job.phase = "Building the report";
    job.result = buildResult(job, acc, (Date.now() - t0) / 1000);
    job.state = "done";
  } catch (e) {
    const msg = String(e?.message || e);
    if (/zip|central directory|end of central/i.test(msg)) {
      job.error = "That zip is damaged and could not be opened.";
    } else {
      job.error = `${e?.name || "Error"}: ${msg}`;
    }
    job.state = "error";
  }
}

export function createJobId() {
  return crypto.randomBytes(6).toString("hex");
}
