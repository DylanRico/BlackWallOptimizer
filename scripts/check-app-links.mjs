// Validates catalogs/apps.json schema and HTTPS direct installer URLs.
// Default mode validates schema and URL safety locally (offline).
// Pass --online to also check live HTTP reachability without HTTPS downgrades.
// Usage:
//   node scripts/check-app-links.mjs
//   node scripts/check-app-links.mjs --online
import { readFileSync } from "node:fs";

const args = process.argv.slice(2);
const online = args.includes("--online");
const timeoutMs = 15000;

const catalogPath = new URL("../catalogs/apps.json", import.meta.url);
const catalog = JSON.parse(readFileSync(catalogPath, "utf8"));

if (!catalog || !Array.isArray(catalog.apps) || catalog.apps.length === 0) {
  console.error("FAIL: catalogs/apps.json no contiene una lista válida de apps.");
  process.exit(1);
}

const failures = [];
const seenIds = new Set();
const allowedCategories = new Set(Array.isArray(catalog.categories) ? catalog.categories : []);
const validWorkloadPattern = /^Microsoft\.VisualStudio\.Workload\.[A-Za-z0-9_]+$/;
let directCount = 0;
let wingetOnlyCount = 0;

function sanitizeUrlForLog(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username || parsed.password) {
      return `${parsed.protocol}//***@${parsed.host}${parsed.pathname}${parsed.search}`;
    }
    return `${parsed.protocol}//${parsed.host}${parsed.pathname}${parsed.search}`;
  } catch {
    return String(rawUrl || "").replace(/(:\/\/)([^/@\s]+)@/g, "$1***@");
  }
}

function validateHttpsUrl(appId, rawUrl) {
  const safeUrl = sanitizeUrlForLog(rawUrl);
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return `${appId}: fallbackUrl no es una URL válida (${safeUrl})`;
  }
  if (parsed.protocol !== "https:") {
    return `${appId}: fallbackUrl debe usar HTTPS (${safeUrl})`;
  }
  if (parsed.username || parsed.password) {
    return `${appId}: fallbackUrl no puede incluir credenciales (${safeUrl})`;
  }
  if (parsed.hash) {
    return `${appId}: fallbackUrl no puede incluir fragmento (${safeUrl})`;
  }
  if (!parsed.hostname) {
    return `${appId}: fallbackUrl no tiene host (${safeUrl})`;
  }
  return null;
}

const maxRedirects = 5;
const redirectStatuses = new Set([301, 302, 303, 307, 308]);

async function followManualRedirects(startUrl, method, headers) {
  let currentUrl = startUrl;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    let parsedCurrent;
    try {
      parsedCurrent = new URL(currentUrl);
    } catch {
      return { ok: false, status: 0, reason: `URL inválida (${sanitizeUrlForLog(currentUrl)})` };
    }
    if (parsedCurrent.protocol !== "https:") {
      return { ok: false, status: 0, reason: `redirección insegura a ${sanitizeUrlForLog(currentUrl)}` };
    }
    if (parsedCurrent.username || parsedCurrent.password) {
      return { ok: false, status: 0, reason: `URL con credenciales prohibidas (${sanitizeUrlForLog(currentUrl)})` };
    }

    let response;
    try {
      response = await fetch(currentUrl, { method, redirect: "manual", headers, signal: AbortSignal.timeout(timeoutMs) });
    } catch (err) {
      return { ok: false, status: 0, reason: err.message || String(err) };
    }

    if (redirectStatuses.has(response.status)) {
      const location = response.headers.get("location");
      if (!location) {
        return { ok: false, status: response.status, reason: `redirección HTTP ${response.status} sin cabecera Location (${sanitizeUrlForLog(currentUrl)})` };
      }
      let nextParsed;
      try {
        nextParsed = new URL(location, currentUrl);
      } catch {
        return { ok: false, status: response.status, reason: `Location inválido en redirección (${sanitizeUrlForLog(location)})` };
      }
      if (nextParsed.protocol !== "https:") {
        return { ok: false, status: response.status, reason: `redirección insegura a ${sanitizeUrlForLog(nextParsed.href)}` };
      }
      if (nextParsed.username || nextParsed.password) {
        return { ok: false, status: response.status, reason: `redirección con credenciales prohibidas (${sanitizeUrlForLog(nextParsed.href)})` };
      }
      if (hop === maxRedirects) {
        return { ok: false, status: response.status, reason: `demasiadas redirecciones (> ${maxRedirects})` };
      }
      currentUrl = nextParsed.href;
      continue;
    }

    return { ok: response.status >= 200 && response.status < 300, status: response.status, finalUrl: sanitizeUrlForLog(currentUrl) };
  }
  return { ok: false, status: 0, reason: `demasiadas redirecciones (> ${maxRedirects})` };
}

async function checkReachable(rawUrl) {
  const headers = { "User-Agent": "Blackwall-LinkCheck/1" };
  let result = await followManualRedirects(rawUrl, "HEAD", headers);
  if (result.status === 405 || result.status === 403 || result.status === 501) {
    result = await followManualRedirects(rawUrl, "GET", { ...headers, Range: "bytes=0-0" });
  }
  if (!result.ok) {
    return { ok: false, reason: result.reason || `HTTP ${result.status} (${result.finalUrl || sanitizeUrlForLog(rawUrl)})` };
  }
  return { ok: true, status: result.status, finalUrl: result.finalUrl };
}

for (const app of catalog.apps) {
  const id = typeof app.id === "string" ? app.id.trim() : "";
  if (!id) {
    failures.push("Entrada sin id válido.");
    continue;
  }
  if (seenIds.has(id)) failures.push(`${id}: id duplicado en catalogs/apps.json`);
  seenIds.add(id);

  if (typeof app.name !== "string" || !app.name.trim()) failures.push(`${id}: falta name`);
  if (typeof app.latestVersion !== "string" || !app.latestVersion.trim()) failures.push(`${id}: falta latestVersion`);
  if (typeof app.name === "string" && !/\bv\d+/i.test(app.name)) failures.push(`${id}: name debe indicar la versión (${app.name})`);
  if (typeof app.wingetId !== "string" || !app.wingetId.trim()) failures.push(`${id}: falta wingetId`);
  if (allowedCategories.size > 0 && (typeof app.category !== "string" || !allowedCategories.has(app.category))) {
    failures.push(`${id}: categoría no declarada en categories (${app.category || "vacía"})`);
  }
  if (app.installTimeoutMin !== undefined && (!Number.isInteger(app.installTimeoutMin) || app.installTimeoutMin < 1 || app.installTimeoutMin > 60)) {
    failures.push(`${id}: installTimeoutMin debe ser un entero entre 1 y 60`);
  }
  if (app.workloads !== undefined) {
    if (!Array.isArray(app.workloads) || app.workloads.length === 0) {
      failures.push(`${id}: workloads debe ser una lista no vacía`);
    } else {
      for (const w of app.workloads) {
        if (!w || typeof w.id !== "string" || !validWorkloadPattern.test(w.id)) {
          failures.push(`${id}: workload con id no permitido (${w && w.id})`);
        }
        if (!w || typeof w.label !== "string" || !w.label.trim()) {
          failures.push(`${id}: workload sin label (${w && w.id})`);
        }
      }
    }
  }

  const hasText = field => typeof app[field] === "string" && app[field].trim().length > 0;
  for (const field of ["detectPattern", "detectAppx", "detectRegMatch"]) {
    if (app[field] === undefined) continue;
    if (!hasText(field)) {
      failures.push(id + ": falta una expresión válida en " + field);
      continue;
    }
    try {
      new RegExp(app[field], "iu");
    } catch {
      failures.push(id + ": expresión regular inválida en " + field);
    }
  }
  if (!["detectPattern", "detectAppx", "detectCommand", "detectFile"].some(hasText)
      && !(hasText("detectRegKey") && hasText("detectRegValue"))) {
    failures.push(id + ": falta un criterio de detección");
  }

  if (!app.fallbackUrl) {
    wingetOnlyCount++;
    console.log(`${"solo-winget".padEnd(14)} ${id.padEnd(24)} ${app.wingetId}`);
    continue;
  }

  directCount++;
  if (!hasText("silentArgs")) failures.push(id + ": fallbackUrl requiere silentArgs");
  const urlError = validateHttpsUrl(id, app.fallbackUrl);
  if (urlError) {
    failures.push(urlError);
    console.log(`${"invalida".padEnd(14)} ${id.padEnd(24)} ${sanitizeUrlForLog(app.fallbackUrl)}`);
    continue;
  }

  if (typeof app.signer !== "string" || !app.signer.trim()) {
    failures.push(`${id}: fallbackUrl requiere campo signer para verificar firma Authenticode`);
  }
  if (app.installerExt && ![".exe", ".msi"].includes(String(app.installerExt).toLowerCase())) {
    failures.push(`${id}: installerExt no permitido (${app.installerExt})`);
  }

  if (online) {
    const probe = await checkReachable(app.fallbackUrl);
    if (!probe.ok) {
      failures.push(`${id}: ${probe.reason}`);
      console.log(`${"error-http".padEnd(14)} ${id.padEnd(24)} ${probe.reason}`);
    } else {
      console.log(`${("http-" + probe.status).padEnd(14)} ${id.padEnd(24)} ${app.fallbackUrl}`);
    }
  } else {
    console.log(`${"https-ok".padEnd(14)} ${id.padEnd(24)} ${app.fallbackUrl}`);
  }
}

console.log(`\n${catalog.apps.length} apps revisadas · ${directCount} con HTTPS directo · ${wingetOnlyCount} solo WinGet · modo ${online ? "online" : "local"}`);
if (failures.length > 0) {
  console.error("\nFALLOS:\n" + failures.join("\n"));
  process.exit(1);
}
console.log("PASS: catálogo de aplicaciones y enlaces HTTPS verificados");
