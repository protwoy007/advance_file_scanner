import express from "express";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  APP,
  CREDIT,
  MAX_JOBS,
  MAX_UPLOAD,
  ScanJob,
  createJobId,
  isValidZipFile,
  runScanJob,
} from "./scanner.js";
import { extractEntry, openFile, openUrl, pickPath, reveal } from "./local.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT) || 3000;
const HOST = "127.0.0.1";
const TOKEN = crypto.randomBytes(24).toString("base64url");
const TOKEN_BUF = Buffer.from(TOKEN, "utf8");
const WORKDIR = path.join(os.tmpdir(), "zipscanner-" + crypto.randomBytes(4).toString("hex"));
const UPLOADS_DIR = path.join(WORKDIR, "uploads");

const TEMPLATE = fs.readFileSync(path.join(__dirname, "public", "index.html"), "utf8");
const JOBS = new Map();
const UPLOADS = new Map();

function cleanup() {
  try {
    fs.rmSync(WORKDIR, { recursive: true, force: true });
  } catch {
    // ignore cleanup errors
  }
}

function sweepOldTempDirs() {
  const root = os.tmpdir();
  const cutoff = Date.now() - 24 * 3600 * 1000;
  try {
    for (const name of fs.readdirSync(root)) {
      if (!name.startsWith("zipscanner-")) continue;
      const p = path.join(root, name);
      if (p === WORKDIR) continue;
      try {
        if (fs.statSync(p).mtimeMs < cutoff) {
          fs.rmSync(p, { recursive: true, force: true });
        }
      } catch {
        // ignore
      }
    }
  } catch {
    // ignore
  }
}

process.on("exit", cleanup);
for (const signal of ["SIGHUP", "SIGBREAK"]) process.on(signal, () => process.exit(0));
process.on("SIGINT", () => {
  cleanup();
  process.exit(0);
});
process.on("SIGTERM", () => {
  cleanup();
  process.exit(0);
});
sweepOldTempDirs();

function cleanPath(raw) {
  let s = String(raw || "").trim();
  while ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    s = s.slice(1, -1).trim();
  }
  if (!s) return "";
  if (s.startsWith("~")) {
    s = path.join(os.homedir(), s.slice(1));
  }
  return path.resolve(s);
}

function retire(job) {
  job.cancel = true;
  if (job.uploaded && job.root) {
    try {
      fs.unlinkSync(job.root);
    } catch {
      // ignore
    }
  }
}

function startNewJob(kind, root, label, uploaded, terms, source, opts = {}) {
  const job = new ScanJob(createJobId(), kind, root, label, uploaded, terms, source, opts);
  JOBS.set(job.id, job);
  while (JOBS.size > MAX_JOBS) {
    const oldestKey = JOBS.keys().next().value;
    const old = JOBS.get(oldestKey);
    JOBS.delete(oldestKey);
    if (old) retire(old);
  }
  runScanJob(job);
  return job;
}

function renderPage() {
  return TEMPLATE
    .replaceAll("__TOKEN__", TOKEN)
    .replaceAll("__CREDIT__", CREDIT)
    .replaceAll("__APP__", APP);
}

function setCommonHeaders(res) {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
}

function isAuthed(req) {
  const raw = String(req.headers["x-token"] || "");
  const got = Buffer.from(raw, "utf8");
  if (got.length !== TOKEN_BUF.length) return false;
  return crypto.timingSafeEqual(got, TOKEN_BUF);
}

const app = express();
app.disable("x-powered-by");

app.use((req, res, next) => {
  if (!/^(127\.0\.0\.1|localhost)(:\d+)?$/.test(req.headers.host || "")) return res.status(403).send("Forbidden");
  next();
});

app.get("/", (_req, res) => {
  setCommonHeaders(res);
  res.type("html").send(renderPage());
});

app.use("/api", (req, res, next) => {
  setCommonHeaders(res);
  if (!isAuthed(req)) {
    return res.status(403).json({ error: "Forbidden" });
  }
  next();
});

app.post("/api/upload", async (req, res) => {
  const rawName = String(req.query.name || "upload.zip");
  const safeName = rawName.replace(/[^\w .()\-]/g, "_").slice(0, 120) || "upload.zip";
  const contentLength = Number(req.headers["content-length"] || "0");
  if (Number.isFinite(contentLength) && contentLength > MAX_UPLOAD) {
    return res.status(413).json({ error: "That zip is larger than 8 GB." });
  }

  let dest = "";
  try {
    await fsp.mkdir(UPLOADS_DIR, { recursive: true });
    const uid = crypto.randomBytes(8).toString("hex");
    dest = path.join(UPLOADS_DIR, `${uid}.zip`);

    await new Promise((resolve, reject) => {
      let received = 0;
      let aborted = false;
      const ws = fs.createWriteStream(dest);

      req.on("data", (chunk) => {
        if (aborted) return;
        received += chunk.length;
        if (received > MAX_UPLOAD) {
          aborted = true;
          ws.destroy();
          const err = new Error("That zip is larger than 8 GB.");
          err.statusCode = 413;
          reject(err);
        }
      });
      req.on("error", (err) => {
        if (!aborted) {
          aborted = true;
          ws.destroy();
          reject(err);
        }
      });
      ws.on("error", (err) => {
        if (!aborted) {
          aborted = true;
          reject(err);
        }
      });
      ws.on("finish", () => {
        if (aborted) return;
        if (received <= 0) {
          const err = new Error("Empty upload.");
          err.statusCode = 400;
          return reject(err);
        }
        resolve();
      });
      req.pipe(ws);
    });

    const valid = await isValidZipFile(dest);
    if (!valid) {
      await fsp.unlink(dest).catch(() => {});
      return res.status(400).json({ error: "That file is not a valid .zip archive." });
    }

    UPLOADS.set(uid, { path: dest, name: safeName });
    return res.json({ upload: uid });
  } catch (err) {
    if (dest) await fsp.unlink(dest).catch(() => {});
    const code = err?.statusCode || 500;
    return res.status(code).json({ error: err?.message || "Upload failed." });
  }
});

app.use("/api", express.json({ limit: "1mb" }));

let picking = false;

app.post("/api/pick", async (req, res) => {
  if (picking) return res.status(409).json({ error: "A file dialog is already open." });
  picking = true;
  try {
    res.json({ path: await pickPath(req.body?.kind) });
  } catch (err) {
    res.status(500).json({ error: err.message });
  } finally {
    picking = false;
  }
});

app.post("/api/scan", async (req, res) => {
  try {
    const d = req.body && typeof req.body === "object" ? req.body : {};
    const terms = Array.isArray(d.terms)
      ? d.terms.map((t) => String(t).trim()).filter(Boolean).slice(0, 60)
      : [];
    const customRegex = Array.isArray(d.customRegex)
      ? d.customRegex.map((r) => String(r).trim()).filter(Boolean).slice(0, 12)
      : [];
    const exclude = Array.isArray(d.exclude)
      ? d.exclude.map((e) => String(e).trim()).filter(Boolean).slice(0, 40)
      : [];
    const opts = { customRegex, exclude };
    const source = cleanPath(d.source);

    if (d.upload) {
      const uid = String(d.upload);
      const item = UPLOADS.get(uid);
      if (!item) {
        return res.status(400).json({ error: "That upload is no longer available. Drop the zip again." });
      }
      UPLOADS.delete(uid);
      const job = startNewJob("zip", item.path, item.name, true, terms, source, opts);
      return res.json({ job: job.id });
    }

    const p = cleanPath(d.path);
    if (!p || !fs.existsSync(p)) {
      return res.status(400).json({ error: "That path does not exist." });
    }
    const st = await fsp.stat(p);
    if (st.isDirectory()) {
      const job = startNewJob("folder", p, p, false, terms, "", opts);
      return res.json({ job: job.id });
    }
    if (await isValidZipFile(p)) {
      const job = startNewJob("zip", p, p, false, terms, source, opts);
      return res.json({ job: job.id });
    }
    return res.status(400).json({ error: "That is not a .zip file or a folder." });
  } catch (err) {
    return res.status(500).json({ error: `${err?.name || "Error"}: ${err?.message || err}` });
  }
});

app.get("/api/progress", (req, res) => {
  const job = JOBS.get(String(req.query.job || ""));
  if (!job) return res.status(404).json({ error: "That scan is no longer available." });
  res.json(job.snapshot());
});

app.get("/api/result", (req, res) => {
  const job = JOBS.get(String(req.query.job || ""));
  if (!job) return res.status(404).json({ error: "That scan is no longer available." });
  if (job.state !== "done") return res.status(409).json({ error: "The scan is not finished." });
  res.json(job.result);
});

app.post("/api/cancel", (req, res) => {
  const d = req.body && typeof req.body === "object" ? req.body : {};
  const job = JOBS.get(String(d.job || ""));
  if (!job) return res.status(404).json({ error: "That scan is no longer available." });
  job.cancel = true;
  res.json({ ok: true });
});

app.post("/api/open", async (req, res) => {
  const d = req.body || {};
  const job = JOBS.get(String(d.job || ""));
  const item = job?.files[Number(d.file)];
  if (!item) return res.status(404).json({ error: "That file is no longer available. Scan again." });
  const line = Number.isInteger(d.line) && d.line > 0 ? d.line : null;
  const target = item.real || item.outer || (job.uploaded || job.kind === "folder" ? null : job.root);
  try {
    if (target && !fs.existsSync(target)) throw new Error("That file was moved or deleted. Scan again.");
    if (d.action === "reveal") {
      if (!target) throw new Error("There is no original file to show.");
      await reveal(target);
      return res.json({ message: "Shown in folder." });
    }
    if (item.real) return res.json({ message: await openFile(item.real, line) });
    if (item.chain.length > 1 || job.kind === "folder") {
      if (!target) throw new Error("This file is inside an archive. Extract it first.");
      await reveal(target);
      return res.json({ message: "This file is inside an archive, so the archive is shown." });
    }
    const copy = await extractEntry(job.root, item.chain[0], path.join(WORKDIR, "open", job.id, String(Number(d.file))));
    const message = await openFile(copy, line);
    res.json({ message: `${message} This is a temporary copy, so edit your original.` });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.use((_req, res) => {
  res.status(404).json({ error: "Not found" });
});

app.use((err, _req, res, _next) => {
  if (err?.type === "entity.parse.failed") {
    return res.status(400).json({ error: "Bad request." });
  }
  res.status(500).json({ error: err?.message || "Server error." });
});

function listen(port, tries) {
  const server = http.createServer(app);
  server.once("error", (err) => {
    if (err.code === "EADDRINUSE" && tries > 1) return listen(port + 1, tries - 1);
    console.error(err.message);
    process.exit(1);
  });
  server.listen(port, HOST, () => {
    const url = `http://${HOST}:${port}`;
    console.log(`${APP} | ${CREDIT}`);
    console.log(`Running at ${url}`);
    console.log("Keep this window open. Press Ctrl+C to stop.");
    if (!process.env.NO_OPEN) openUrl(url);
  });
}

listen(PORT, 20);
