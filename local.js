import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { spawn, execFile, execFileSync } from "node:child_process";
import { pipeline } from "node:stream/promises";
import yauzl from "yauzl";

const WIN = process.platform === "win32";
const MAC = process.platform === "darwin";
const OPENER = WIN ? "explorer.exe" : MAC ? "open" : "xdg-open";
const VIEWER = new Set([".pdf", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"]);
const NO_OPEN = new Set([".exe", ".dll", ".msi", ".scr", ".com", ".jar", ".apk", ".bin", ".so", ".dylib", ".class", ".zip", ".7z", ".rar", ".gz", ".tar", ".db", ".sqlite", ".lnk", ".desktop", ".p12", ".pfx", ".jks"]);

function findCode() {
  try {
    const found = execFileSync(WIN ? "where" : "which", [WIN ? "code.cmd" : "code"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).split(/\r?\n/)[0].trim();
    if (!WIN) return found;
    const exe = path.resolve(path.dirname(found), "..", "Code.exe");
    return fs.existsSync(exe) ? exe : "";
  } catch {
    return "";
  }
}

const CODE = findCode();

function launch(cmd, args, opts = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { detached: true, stdio: "ignore", ...opts });
    child.once("error", () => reject(new Error("Could not open it. Use Copy path instead.")));
    child.once("spawn", () => {
      child.unref();
      resolve();
    });
  });
}

export function openUrl(url) {
  launch(OPENER, [url]).catch(() => {});
}

export function pickPath(kind) {
  let cmd = "zenity";
  let args = ["--file-selection", kind === "folder" ? "--directory" : "--file-filter=*.zip"];
  if (WIN) {
    const dialog = kind === "folder"
      ? "$d=New-Object System.Windows.Forms.FolderBrowserDialog;$p='SelectedPath'"
      : "$d=New-Object System.Windows.Forms.OpenFileDialog;$d.Filter='Zip files|*.zip';$p='FileName'";
    cmd = "powershell.exe";
    args = ["-NoProfile", "-STA", "-Command", `Add-Type -AssemblyName System.Windows.Forms;[Console]::OutputEncoding=[Text.Encoding]::UTF8;${dialog};$o=New-Object System.Windows.Forms.Form -Property @{TopMost=$true};if($d.ShowDialog($o) -eq 'OK'){$d.$p}`];
  } else if (MAC) {
    cmd = "osascript";
    args = ["-e", kind === "folder" ? "POSIX path of (choose folder)" : 'POSIX path of (choose file of type {"zip"})'];
  }
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { encoding: "utf8" }, (err, out) => {
      if (err && err.code !== 1) return reject(new Error("No file dialog available. Paste the path instead."));
      resolve(String(out).trim());
    });
  });
}

export async function reveal(file) {
  if (WIN) return launch(OPENER, [`/select,"${file}"`], { windowsVerbatimArguments: true });
  if (MAC) return launch(OPENER, ["-R", file]);
  return launch(OPENER, [path.dirname(file)]);
}

export async function openFile(file, line) {
  const ext = path.extname(file).toLowerCase();
  if (NO_OPEN.has(ext)) {
    await reveal(file);
    return "Shown in its folder. This file type is not opened, for safety.";
  }
  if (VIEWER.has(ext)) {
    await launch(OPENER, [file]);
    return "Opened in the default viewer.";
  }
  if (CODE) {
    await launch(CODE, ["-g", line ? `${file}:${line}` : file]);
    return "Opened in VS Code.";
  }
  if (WIN) await launch("notepad.exe", [file]);
  else if (MAC) await launch(OPENER, ["-t", file]);
  else await launch(OPENER, [file]);
  return line ? `Opened. Go to line ${line}.` : "Opened.";
}

export function extractEntry(zipPath, name, destDir) {
  let base = path.posix.basename(name.replace(/\\/g, "/")).replace(/[<>:"|?*\x00-\x1f]/g, "_").replace(/[. ]+$/, "") || "file";
  if (/^(con|prn|aux|nul|com\d|lpt\d)(\.|$)/i.test(base)) base = "_" + base;
  return new Promise((resolve, reject) => {
    yauzl.open(zipPath, { lazyEntries: true }, (err, zip) => {
      if (err) return reject(err);
      zip.on("error", reject);
      zip.on("end", () => reject(new Error("File not found in the zip.")));
      zip.on("entry", (entry) => {
        if (entry.fileName !== name) return zip.readEntry();
        zip.openReadStream(entry, async (streamErr, stream) => {
          if (streamErr) return reject(streamErr);
          try {
            await fsp.mkdir(destDir, { recursive: true });
            const dest = path.join(destDir, base);
            await pipeline(stream, fs.createWriteStream(dest));
            zip.close();
            resolve(dest);
          } catch (e) {
            reject(e);
          }
        });
      });
      zip.readEntry();
    });
  });
}
