require("dotenv").config();
const express = require("express");
const cors = require("cors");
const admin = require("firebase-admin");
const { initializeApp, getApps, cert } = require("firebase-admin/app");
const { getFirestore, FieldValue } = require("firebase-admin/firestore");
const { ProxyAgent, fetch: undiciFetch } = require("undici");

const app = express();
const PORT = process.env.PORT || 3000;
const SERVER_START_TIME = Date.now();

// -------------------- CONFIGURATION --------------------
const IMB_API_URL = "https://secure.imbpayment.in/api/v1/verification/upi-verify";
const IMB_CLIENT_ID = (process.env.IMB_CLIENT_ID || "").trim();
const IMB_CLIENT_SECRET = (process.env.IMB_CLIENT_SECRET || "").trim();
const IMB_MERCHANT_CODE = (process.env.IMB_MERCHANT_CODE || "").trim();
const IMB_TIMEOUT_MS = 25000;

// -------------------- IMB-ONLY STATIC IP PROXY (TEMP HARDCODED) --------------------
const IMB_PROXY_HOST = "198.23.243.226";
const IMB_PROXY_PORT = "6361";
const IMB_PROXY_USER = "iuavcgrq";
const IMB_PROXY_PASS = "e5lylddb3b3p";
const IMB_PROXY_URL = (
  process.env.IMB_PROXY_URL ||
  `http://${IMB_PROXY_USER}:${IMB_PROXY_PASS}@${IMB_PROXY_HOST}:${IMB_PROXY_PORT}`
).trim();
const IMB_PROXY_TIMEOUT_MS = 35000; // Extra headroom for proxy handshake + bank switch
const IMB_PROXY_MAX_RETRIES = 1; // Retry once ONLY on proxy transport error before IMB responds

const imbProxyStats = {
  enabled: false,
  host: `${IMB_PROXY_HOST}:${IMB_PROXY_PORT}`,
  exitIp: IMB_PROXY_HOST,
  totalCalls: 0,
  succeeded: 0,
  failed: 0,
  retries: 0,
  lastLatencyMs: null,
  lastCallAt: null,
  lastError: null,
};

function describeErrorChain(err) {
  const parts = [];
  let cursor = err;
  let depth = 0;
  while (cursor && depth < 5) {
    const code = cursor.code ? `[${cursor.code}] ` : "";
    const msg = cursor.message || String(cursor);
    if (msg) parts.push(`${code}${msg}`);
    cursor = cursor.cause;
    depth += 1;
  }
  return parts.join(" -> ") || "Unknown error";
}

let imbProxyAgent = null;
if (IMB_PROXY_URL) {
  try {
    const parsedProxy = new URL(IMB_PROXY_URL);
    const cleanProxyUri = `${parsedProxy.protocol}//${parsedProxy.hostname}${
      parsedProxy.port ? `:${parsedProxy.port}` : ""
    }`;
    const proxyUser = decodeURIComponent(parsedProxy.username || "");
    const proxyPass = decodeURIComponent(parsedProxy.password || "");

    imbProxyStats.host = `${parsedProxy.hostname}:${parsedProxy.port || "80"}`;
    imbProxyStats.exitIp = parsedProxy.hostname;

    const proxyOptions = {
      uri: cleanProxyUri,
      headersTimeout: IMB_PROXY_TIMEOUT_MS,
      bodyTimeout: IMB_PROXY_TIMEOUT_MS,
    };

    if (proxyUser || proxyPass) {
      proxyOptions.token = `Basic ${Buffer.from(`${proxyUser}:${proxyPass}`).toString("base64")}`;
    }

    imbProxyAgent = new ProxyAgent(proxyOptions);
    imbProxyStats.enabled = true;
    console.log(`[Proxy] IMB-only static IP routing active (${imbProxyStats.exitIp}:${parsedProxy.port || "80"})`);
  } catch (err) {
    imbProxyStats.enabled = false;
    imbProxyStats.lastError = describeErrorChain(err);
    console.error("[Proxy] Failed to initialize IMB ProxyAgent:", imbProxyStats.lastError);
  }
}

function isTransientProxyTransportError(err) {
  if (!err || err.name === "AbortError") return false;
  const fullChain = describeErrorChain(err).toLowerCase();
  if (fullChain.includes("407") || fullChain.includes("proxy authentication")) {
    return false; // Do not retry auth rejections
  }
  const code = err.code || err.cause?.code || "";
  return (
    [
      "ECONNRESET",
      "ECONNREFUSED",
      "ETIMEDOUT",
      "EPIPE",
      "UND_ERR_CONNECT_TIMEOUT",
      "UND_ERR_SOCKET",
    ].includes(code) ||
    fullChain.includes("socket") ||
    fullChain.includes("proxy") ||
    fullChain.includes("fetch failed")
  );
}

const GEMINI_MODEL = (process.env.GEMINI_MODEL || "gemini-3.5-flash-lite").trim();
const GEMINI_KEYS = (process.env.GEMINI_API_KEYS || "")
  .split(",")
  .map((k) => k.trim())
  .filter(Boolean);

const APP_SECRET = (process.env.APP_SECRET || "").trim();
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || "*")
  .split(",")
  .map((o) => o.trim())
  .filter(Boolean);

const FIRESTORE_COLLECTION = "upi_cache";
const FIRESTORE_DOC_ID = "records";
const FIRESTORE_INVALID_DOC_ID = "invalid_records";
const INVALID_CACHE_TTL_DAYS = 30;
const INVALID_CACHE_TTL_MS = INVALID_CACHE_TTL_DAYS * 24 * 60 * 60 * 1000;
const INVALID_PURGE_INTERVAL_MS = 24 * 60 * 60 * 1000; // Daily batched cleanup sweep
const INVALID_PURGE_BATCH_SIZE = 400; // Safely under Firestore's 500 field-transform limit
const INVALID_CACHE_MAX_ENTRIES = 4500; // Soft cap to stay safely below Firestore's 1 MiB doc limit
const INVALID_SNAPSHOT_PURGE_COOLDOWN_MS = 60 * 1000; // Prevents retry storms on transient Firestore errors

// -------------------- MIDDLEWARE --------------------
app.use(
  cors({
    origin: (origin, callback) => {
      if (!origin || ALLOWED_ORIGINS.includes("*") || ALLOWED_ORIGINS.includes(origin)) {
        return callback(null, true);
      }
      return callback(new Error("Not allowed by CORS"));
    },
  })
);
app.use(express.json({ limit: "100kb" }));

// Optional App Secret middleware for /api/* routes
function verifyAppSecret(req, res, next) {
  if (!APP_SECRET) return next();
  const provided = req.headers["x-app-secret"];
  if (provided !== APP_SECRET) {
    return res.status(401).json({
      success: false,
      status: "unauthorized",
      message: "Invalid app secret",
    });
  }
  return next();
}

// -------------------- FIRESTORE SINGLE-DOC CACHE --------------------
let db = null;
let cacheDocRef = null;
let invalidCacheDocRef = null;
let firestoreConnected = false;
let invalidFirestoreConnected = false;
let upiCache = new Map(); // RAM mirror of the single Firestore document
let invalidUpiCache = new Map(); // RAM mirror of the 30-day invalid UPI Firestore document
const inFlightRequests = new Map(); // Prevents double-billing on double-clicks

let invalidPurgeTimer = null;
let invalidPurgeRunning = false;
let lastSnapshotPurgeAttemptAt = 0;

const invalidCacheStats = {
  cacheHits: 0,
  expiredRevalidations: 0,
  promotedToValid: 0,
  totalPurged: 0,
  totalEvicted: 0,
  lastPurgeCount: 0,
  lastPurgeAt: null,
  lastSweepAt: null,
  lastPurgeReason: null,
};

function encodeKey(upiId) {
  return upiId.replace(/\./g, "__DOT__");
}

function decodeKey(safeKey) {
  return safeKey.replace(/__DOT__/g, ".");
}

function getInvalidEntryExpiresAtMs(entry) {
  if (!entry || typeof entry !== "object") return 0;
  if (typeof entry.expires_at === "number" && Number.isFinite(entry.expires_at)) {
    return entry.expires_at;
  }
  if (typeof entry.expires_at === "string") {
    const parsed = Date.parse(entry.expires_at);
    if (Number.isFinite(parsed)) return parsed;
  }
  if (typeof entry.verified_at === "string") {
    const verifiedMs = Date.parse(entry.verified_at);
    if (Number.isFinite(verifiedMs)) return verifiedMs + INVALID_CACHE_TTL_MS;
  }
  return 0;
}

function isInvalidEntryActive(entry, nowMs = Date.now()) {
  const expiresAtMs = getInvalidEntryExpiresAtMs(entry);
  return expiresAtMs > nowMs;
}

function buildCompactInvalidEntry(record, nowMs = Date.now()) {
  const expiresAtMs = nowMs + INVALID_CACHE_TTL_MS;
  const aiObj = record?.ai && typeof record.ai === "object" ? record.ai : {};
  const summary =
    String(aiObj.summary || "").trim() ||
    "This UPI ID could not be confirmed as an active bank account.";

  return {
    verified_at: record.verified_at || new Date(nowMs).toISOString(),
    expires_at: expiresAtMs,
    imb_status: String(record.imb_status || "not_found").slice(0, 64),
    imb_note: String(record.imb_note || "").slice(0, 160),
    request_id: String(record.request_id || "").slice(0, 96),
    ai: {
      badge: "Unverified UPI",
      risk_level: "high",
      summary: summary.slice(0, 240),
      model_used: String(aiObj.model_used || GEMINI_MODEL || "fallback").slice(0, 64),
    },
  };
}

function reconstructInvalidRecord(normalizedUpi, compactEntry) {
  const bankInfo = resolveBankDetails(normalizedUpi);
  const expiresAtMs = getInvalidEntryExpiresAtMs(compactEntry);
  const savedAi = compactEntry?.ai && typeof compactEntry.ai === "object" ? compactEntry.ai : {};
  const fallbackSummary = "This UPI ID could not be confirmed as an active bank account.";
  const rawSummary = String(savedAi.summary || "").trim();
  const safeSummary =
    !rawSummary ||
    (/\b(verified|active|valid|registered|legitimate|safe to pay)\b/i.test(rawSummary) &&
      !/\b(not|unverified|no|invalid|inactive|cannot|could not|do not|don't)\b/i.test(rawSummary))
      ? fallbackSummary
      : rawSummary;

  return {
    success: true,
    status: "not_found",
    upi_id: normalizedUpi,
    account_exists: false,
    account_name: "",
    bank_name: bankInfo.bank_name,
    bank_logo: bankInfo.bank_logo,
    handle: bankInfo.handle,
    imb_status: compactEntry?.imb_status || "not_found",
    imb_note: compactEntry?.imb_note || "",
    request_id: compactEntry?.request_id || "",
    ai: {
      badge: "Unverified UPI",
      risk_level: "high",
      summary: safeSummary,
      model_used: savedAi.model_used || GEMINI_MODEL || "fallback",
    },
    verified_at: compactEntry?.verified_at || new Date().toISOString(),
    cache_expires_at: expiresAtMs ? new Date(expiresAtMs).toISOString() : null,
  };
}

function hasExpiredOrOverflowInvalidEntries(nowMs = Date.now()) {
  if (invalidUpiCache.size > INVALID_CACHE_MAX_ENTRIES) return true;
  for (const entry of invalidUpiCache.values()) {
    if (!isInvalidEntryActive(entry, nowMs)) return true;
  }
  return false;
}

async function purgeExpiredInvalidCache(reason = "scheduled") {
  if (invalidPurgeRunning) {
    return { purged: 0, evicted: 0, skipped: true };
  }

  invalidPurgeRunning = true;
  const nowMs = Date.now();
  invalidCacheStats.lastSweepAt = new Date(nowMs).toISOString();

  try {
    const expiredUpis = [];
    const activeEntries = [];

    for (const [upiId, entry] of invalidUpiCache.entries()) {
      const expiresAtMs = getInvalidEntryExpiresAtMs(entry);
      if (expiresAtMs <= nowMs) {
        expiredUpis.push(upiId);
      } else {
        activeEntries.push({ upiId, expiresAtMs });
      }
    }

    // Soft-cap protection: evict oldest-expiring entries if cache exceeds max size
    const evictedUpis = [];
    if (activeEntries.length > INVALID_CACHE_MAX_ENTRIES) {
      activeEntries.sort((a, b) => a.expiresAtMs - b.expiresAtMs);
      const excessCount = activeEntries.length - INVALID_CACHE_MAX_ENTRIES;
      for (let i = 0; i < excessCount; i++) {
        evictedUpis.push(activeEntries[i].upiId);
      }
    }

    const keysToDelete = [...expiredUpis, ...evictedUpis];
    if (!keysToDelete.length) {
      return { purged: 0, evicted: 0, skipped: false };
    }

    // Remove immediately from RAM
    for (const upiId of keysToDelete) {
      invalidUpiCache.delete(upiId);
    }

    // Delete in safe batches from Firestore (<= 400 field transforms per update)
    if (invalidCacheDocRef) {
      for (let i = 0; i < keysToDelete.length; i += INVALID_PURGE_BATCH_SIZE) {
        const batchKeys = keysToDelete.slice(i, i + INVALID_PURGE_BATCH_SIZE);
        const updatePayload = {};
        for (const upiId of batchKeys) {
          updatePayload[encodeKey(upiId)] = FieldValue.delete();
        }
        try {
          await invalidCacheDocRef.update(updatePayload);
        } catch (err) {
          if (err?.code === 5 || String(err?.message || "").toLowerCase().includes("not_found")) {
            break;
          }
          throw err;
        }
      }
    }

    invalidCacheStats.totalPurged += expiredUpis.length;
    invalidCacheStats.totalEvicted += evictedUpis.length;
    invalidCacheStats.lastPurgeCount = keysToDelete.length;
    invalidCacheStats.lastPurgeAt = new Date().toISOString();
    invalidCacheStats.lastPurgeReason = reason;

    console.log(
      `[InvalidCache] Auto-cleanup (${reason}): purged ${expiredUpis.length} expired, evicted ${evictedUpis.length} over-cap. Remaining: ${invalidUpiCache.size}`
    );

    return { purged: expiredUpis.length, evicted: evictedUpis.length, skipped: false };
  } catch (err) {
    console.error(`[InvalidCache] Cleanup error (${reason}):`, err.message);
    return { purged: 0, evicted: 0, error: err.message };
  } finally {
    invalidPurgeRunning = false;
  }
}

function startInvalidCachePurgeScheduler() {
  if (invalidPurgeTimer) return;
  invalidPurgeTimer = setInterval(() => {
    purgeExpiredInvalidCache("daily-interval").catch(() => {});
  }, INVALID_PURGE_INTERVAL_MS);
  if (typeof invalidPurgeTimer.unref === "function") {
    invalidPurgeTimer.unref();
  }
}

function initFirebase() {
  const rawCred = process.env.FIREBASE_CREDENTIAL;
  if (!rawCred) {
    console.warn("[Firebase] FIREBASE_CREDENTIAL not set. Running in RAM-only cache mode.");
    return;
  }

  try {
    const serviceAccount = JSON.parse(rawCred);
    if (serviceAccount.private_key) {
      serviceAccount.private_key = serviceAccount.private_key.replace(/\\n/g, "\n");
    }

    // Modular firebase-admin v14+ initialization (compatible with v14.5.1)
    if (!getApps().length) {
      initializeApp({
        credential: cert(serviceAccount),
      });
    }

    db = getFirestore();
    cacheDocRef = db.collection(FIRESTORE_COLLECTION).doc(FIRESTORE_DOC_ID);
    invalidCacheDocRef = db.collection(FIRESTORE_COLLECTION).doc(FIRESTORE_INVALID_DOC_ID);

    // Single onSnapshot listener = 1 Firestore read on startup, 0 reads per UPI check
    cacheDocRef.onSnapshot(
      (docSnap) => {
        firestoreConnected = true;
        if (docSnap.exists) {
          const data = docSnap.data() || {};
          const nextCache = new Map();
          for (const [safeKey, value] of Object.entries(data)) {
            if (value && typeof value === "object") {
              nextCache.set(decodeKey(safeKey), value);
            }
          }
          upiCache = nextCache;
          console.log(`[Firebase] Snapshot synced. Cached UPIs in RAM: ${upiCache.size}`);
        } else {
          upiCache = new Map();
          console.log("[Firebase] Snapshot connected. Cache document will be created on first save.");
        }
      },
      (err) => {
        firestoreConnected = false;
        console.error("[Firebase] Snapshot listener error:", err.message);
      }
    );

    // Dedicated real-time listener for 30-day invalid UPI cache document
    invalidCacheDocRef.onSnapshot(
      (docSnap) => {
        invalidFirestoreConnected = true;
        if (docSnap.exists) {
          const data = docSnap.data() || {};
          const nextInvalidCache = new Map();
          for (const [safeKey, value] of Object.entries(data)) {
            if (value && typeof value === "object") {
              nextInvalidCache.set(decodeKey(safeKey), value);
            }
          }
          invalidUpiCache = nextInvalidCache;
          console.log(
            `[Firebase] Invalid-cache snapshot synced. 30-day invalid UPIs in RAM: ${invalidUpiCache.size}`
          );

          // Automatically purge any expired (>30 days) or over-cap entries after sync
          const nowMs = Date.now();
          if (
            hasExpiredOrOverflowInvalidEntries(nowMs) &&
            nowMs - lastSnapshotPurgeAttemptAt >= INVALID_SNAPSHOT_PURGE_COOLDOWN_MS
          ) {
            lastSnapshotPurgeAttemptAt = nowMs;
            purgeExpiredInvalidCache("snapshot-sync").catch(() => {});
          }
        } else {
          invalidUpiCache = new Map();
          console.log(
            "[Firebase] Invalid-cache snapshot connected. Document will be created on first invalid UPI."
          );
        }
      },
      (err) => {
        invalidFirestoreConnected = false;
        console.error("[Firebase] Invalid-cache snapshot listener error:", err.message);
      }
    );
  } catch (err) {
    firestoreConnected = false;
    invalidFirestoreConnected = false;
    console.error("[Firebase] Initialization failed:", err.message);
  }
}

async function saveToCache(upiId, record) {
  upiCache.set(upiId, record);
  if (!cacheDocRef) return;

  try {
    const safeKey = encodeKey(upiId);
    await cacheDocRef.set({ [safeKey]: record }, { merge: true });
  } catch (err) {
    console.error(`[Firebase] Failed to persist ${upiId}:`, err.message);
  }
}

async function removeFromCache(upiId) {
  upiCache.delete(upiId);
  if (!cacheDocRef) return;

  try {
    const safeKey = encodeKey(upiId);
    await cacheDocRef.update({ [safeKey]: FieldValue.delete() });
    console.log(`[Firebase] Purged invalid cached record for ${upiId}`);
  } catch (err) {
    console.warn(`[Firebase] Failed to purge ${upiId}:`, err.message);
  }
}

async function saveToInvalidCache(upiId, record) {
  const compactEntry = buildCompactInvalidEntry(record, Date.now());
  invalidUpiCache.set(upiId, compactEntry);

  if (invalidCacheDocRef) {
    try {
      const safeKey = encodeKey(upiId);
      await invalidCacheDocRef.set({ [safeKey]: compactEntry }, { merge: true });
    } catch (err) {
      console.error(`[Firebase] Failed to persist 30-day invalid UPI ${upiId}:`, err.message);
    }
  }

  // Trigger non-blocking eviction sweep if soft cap is exceeded
  if (invalidUpiCache.size > INVALID_CACHE_MAX_ENTRIES) {
    purgeExpiredInvalidCache("capacity-eviction").catch(() => {});
  }

  return compactEntry;
}

async function removeFromInvalidCache(upiId) {
  const existed = invalidUpiCache.delete(upiId);
  if (!invalidCacheDocRef) return existed;

  try {
    const safeKey = encodeKey(upiId);
    await invalidCacheDocRef.update({ [safeKey]: FieldValue.delete() });
    console.log(`[Firebase] Removed ${upiId} from 30-day invalid cache`);
  } catch (err) {
    if (err?.code !== 5 && !String(err?.message || "").toLowerCase().includes("not_found")) {
      console.warn(`[Firebase] Failed to remove ${upiId} from invalid cache:`, err.message);
    }
  }
  return existed;
}

initFirebase();
startInvalidCachePurgeScheduler();

// -------------------- BANK & LOGO MAPPER --------------------
const DEFAULT_LOGO =
  "https://t2.gstatic.com/faviconV2?client=SOCIAL&type=FAVICON&fallback_opts=TYPE,SIZE,URL&url=https://www.npci.org.in&size=128";

function logoFromDomain(domain) {
  return `https://t2.gstatic.com/faviconV2?client=SOCIAL&type=FAVICON&fallback_opts=TYPE,SIZE,URL&url=https://${domain}&size=128`;
}

const HANDLE_BANK_MAP = {
  // Google Pay
  oksbi: { bank: "State Bank of India (Google Pay)", domain: "sbi.co.in" },
  okhdfcbank: { bank: "HDFC Bank (Google Pay)", domain: "hdfcbank.com" },
  okicici: { bank: "ICICI Bank (Google Pay)", domain: "icicibank.com" },
  okaxis: { bank: "Axis Bank (Google Pay)", domain: "axisbank.com" },

  // PhonePe
  ybl: { bank: "Yes Bank (PhonePe)", domain: "yesbank.in" },
  ibl: { bank: "ICICI Bank (PhonePe)", domain: "icicibank.com" },
  axl: { bank: "Axis Bank (PhonePe)", domain: "axisbank.com" },

  // Paytm
  paytm: { bank: "Paytm Payments Bank", domain: "paytm.com" },
  ptyes: { bank: "Yes Bank (Paytm)", domain: "yesbank.in" },
  ptaxis: { bank: "Axis Bank (Paytm)", domain: "axisbank.com" },
  pthdfc: { bank: "HDFC Bank (Paytm)", domain: "hdfcbank.com" },
  ptsbi: { bank: "State Bank of India (Paytm)", domain: "sbi.co.in" },

  // Amazon Pay / CRED / MobiKwik / Slice / Navi / Jupiter
  apl: { bank: "Axis Bank (Amazon Pay)", domain: "amazon.in" },
  rapl: { bank: "RBL Bank (Amazon Pay)", domain: "rblbank.com" },
  axisb: { bank: "Axis Bank (CRED)", domain: "axisbank.com" },
  ikwik: { bank: "HDFC Bank (MobiKwik)", domain: "mobikwik.com" },
  slice: { bank: "Slice Small Finance Bank", domain: "sliceit.com" },
  naviaxis: { bank: "Axis Bank (Navi)", domain: "navi.com" },
  jupiteraxis: { bank: "Axis Bank (Jupiter)", domain: "jupiter.money" },
  freecharge: { bank: "Axis Bank (Freecharge)", domain: "freecharge.in" },
  superyes: { bank: "Yes Bank (Super.Money)", domain: "yesbank.in" },

  // Direct Bank Handles
  sbi: { bank: "State Bank of India", domain: "sbi.co.in" },
  hdfcbank: { bank: "HDFC Bank", domain: "hdfcbank.com" },
  hdfc: { bank: "HDFC Bank", domain: "hdfcbank.com" },
  payzapp: { bank: "HDFC Bank (PayZapp)", domain: "hdfcbank.com" },
  icici: { bank: "ICICI Bank", domain: "icicibank.com" },
  axisbank: { bank: "Axis Bank", domain: "axisbank.com" },
  kotak: { bank: "Kotak Mahindra Bank", domain: "kotak.com" },
  barodampay: { bank: "Bank of Baroda", domain: "bankofbaroda.in" },
  cnrb: { bank: "Canara Bank", domain: "canarabank.com" },
  pnb: { bank: "Punjab National Bank", domain: "pnbindia.in" },
  unionbank: { bank: "Union Bank of India", domain: "unionbankofindia.co.in" },
  uboi: { bank: "Union Bank of India", domain: "unionbankofindia.co.in" },
  indus: { bank: "IndusInd Bank", domain: "indusind.com" },
  federal: { bank: "Federal Bank", domain: "federalbank.co.in" },
  fbl: { bank: "Federal Bank", domain: "federalbank.co.in" },
  idfcfirst: { bank: "IDFC FIRST Bank", domain: "idfcfirstbank.com" },
  idfcbank: { bank: "IDFC FIRST Bank", domain: "idfcfirstbank.com" },
  rbl: { bank: "RBL Bank", domain: "rblbank.com" },
  yesbank: { bank: "Yes Bank", domain: "yesbank.in" },
  jio: { bank: "Jio Payments Bank", domain: "jiopaymentsbank.com" },
  airtel: { bank: "Airtel Payments Bank", domain: "airtel.in" },
  postbank: { bank: "India Post Payments Bank", domain: "ippbonline.com" },
  iob: { bank: "Indian Overseas Bank", domain: "iob.in" },
  indianbank: { bank: "Indian Bank", domain: "indianbank.in" },
  kvb: { bank: "Karur Vysya Bank", domain: "kvb.co.in" },
  kvbl: { bank: "Karur Vysya Bank", domain: "kvb.co.in" },
  tmb: { bank: "Tamilnad Mercantile Bank", domain: "tmb.in" },
  sib: { bank: "South Indian Bank", domain: "southindianbank.com" },
  cbi: { bank: "Central Bank of India", domain: "centralbankofindia.co.in" },
  mahb: { bank: "Bank of Maharashtra", domain: "bankofmaharashtra.in" },
  bandhan: { bank: "Bandhan Bank", domain: "bandhanbank.com" },
  aubank: { bank: "AU Small Finance Bank", domain: "aubank.in" },
  equitas: { bank: "Equitas Small Finance Bank", domain: "equitasbank.com" },
  hsbc: { bank: "HSBC India", domain: "hsbc.co.in" },
  dbs: { bank: "DBS Bank India", domain: "dbs.com" },
  upi: { bank: "BHIM UPI (NPCI)", domain: "npci.org.in" },
};

function resolveBankDetails(upiId) {
  const parts = upiId.split("@");
  const handle = (parts[1] || "").toLowerCase();
  const match = HANDLE_BANK_MAP[handle];

  if (match) {
    return {
      handle: `@${handle}`,
      bank_name: match.bank,
      bank_logo: logoFromDomain(match.domain),
    };
  }

  return {
    handle: handle ? `@${handle}` : "",
    bank_name: handle ? `${handle.toUpperCase()} (UPI PSP)` : "UPI Bank",
    bank_logo: DEFAULT_LOGO,
  };
}

// -------------------- STRICT IMB VERIFICATION HELPERS --------------------
const INVALID_HOLDER_NAMES = new Set([
  "",
  "n/a",
  "na",
  "null",
  "none",
  "nil",
  "-",
  "--",
  "---",
  "unknown",
  "not found",
  "invalid",
  "invalid upi",
  "invalid vpa",
  "failed",
  "failure",
  "error",
  "false",
  "undefined",
  "no record",
  "not available",
  "unverified",
  "does not exist",
]);

const IMB_FAILURE_STATUSES = new Set([
  "failed",
  "failure",
  "invalid",
  "not_found",
  "not found",
  "inactive",
  "error",
  "rejected",
  "declined",
  "false",
  "no_record",
  "unverified",
]);

function hasValidHolderName(name, upiId = "") {
  const cleaned = String(name || "").trim();
  if (!cleaned) return false;
  const lower = cleaned.toLowerCase();
  if (INVALID_HOLDER_NAMES.has(lower)) return false;
  if (upiId && lower === String(upiId).trim().toLowerCase()) return false;
  return true;
}

function isValidCachedRecord(record) {
  if (!record || typeof record !== "object") return false;
  return (
    record.account_exists === true &&
    record.status === "verified" &&
    hasValidHolderName(record.account_name, record.upi_id)
  );
}

function isImbNotFoundResponse(response, result) {
  if (!result || typeof result !== "object") return false;
  const data = result.data && typeof result.data === "object" ? result.data : null;

  // Explicit account_exists === false / "false" inside data
  if (data && data.account_exists !== undefined && data.account_exists !== null) {
    const raw = String(data.account_exists).trim().toLowerCase();
    if (
      data.account_exists === false ||
      data.account_exists === 0 ||
      raw === "false" ||
      raw === "no" ||
      raw === "0"
    ) {
      return true;
    }
  }

  // Never treat auth/billing/rate-limit/server outages as "not found"
  if ([401, 402, 403, 407, 429, 500, 502, 503, 504].includes(response.status)) {
    return false;
  }

  const combinedText = [
    result.message,
    result.error,
    result.status,
    data?.status,
    data?.note,
    data?.message,
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();

  if (
    /unauthoriz|secret|client|whitelist|ip |balance|credit|wallet|quota|limit|timeout|server error|internal error|maintenance/.test(
      combinedText
    )
  ) {
    return false;
  }

  return (
    response.status === 404 ||
    result.response_code === 404 ||
    /not found|does not exist|doesn't exist|invalid upi|invalid vpa|no record|vpa not|upi not|account not|inactive upi|invalid beneficiary/.test(
      combinedText
    )
  );
}

function buildImbNotFoundPayload(result, upiId) {
  const existingData = result && result.data && typeof result.data === "object" ? result.data : {};
  return {
    ...(result && typeof result === "object" ? result : {}),
    data: {
      ...existingData,
      upi_id: existingData.upi_id || upiId,
      account_exists: false,
      holder_name: "",
      status: existingData.status || (result && result.status) || "not_found",
      note: existingData.note || (result && result.message) || "UPI ID not found",
    },
  };
}

function evaluateImbVerification(imbResponse, imbData, normalizedUpi) {
  const rawExists =
    imbData.account_exists !== undefined
      ? imbData.account_exists
      : imbData.valid !== undefined
      ? imbData.valid
      : imbData.is_valid !== undefined
      ? imbData.is_valid
      : imbData.exists;

  const rawExistsStr = String(rawExists ?? "").trim().toLowerCase();
  const isExplicitlyFalse =
    rawExists === false ||
    rawExists === 0 ||
    rawExistsStr === "false" ||
    rawExistsStr === "no" ||
    rawExistsStr === "0";
  const isExplicitlyTrue =
    !isExplicitlyFalse &&
    (rawExists === true ||
      rawExists === 1 ||
      rawExistsStr === "true" ||
      rawExistsStr === "yes" ||
      rawExistsStr === "1");

  const accountName = String(
    imbData.holder_name ||
      imbData.name ||
      imbData.account_name ||
      imbData.customer_name ||
      imbData.payee_name ||
      ""
  ).trim();

  const dataStatus = String(imbData.status || "").trim().toLowerCase();
  const respStatus = String(imbResponse?.status || "").trim().toLowerCase();
  const noteText = String(imbData.note || imbResponse?.message || "").trim().toLowerCase();

  const hasFailureStatus =
    IMB_FAILURE_STATUSES.has(dataStatus) ||
    IMB_FAILURE_STATUSES.has(respStatus) ||
    /not found|does not exist|doesn't exist|invalid upi|invalid vpa|no record|inactive/.test(
      noteText
    );

  const validName = hasValidHolderName(accountName, normalizedUpi);
  const accountExists = Boolean(isExplicitlyTrue && validName && !hasFailureStatus);

  return {
    accountExists,
    accountName: accountExists ? accountName : "",
  };
}

// -------------------- GEMINI 3.5 FLASH-LITE ROUND-ROBIN --------------------
let geminiPointer = 0;
const keyCooldowns = new Map(); // index -> timestamp until available
const COOLDOWN_MS = 60 * 1000;

async function generateAiInsight({ upiId, accountName, bankName, accountExists }) {
  const fallbackAi = {
    badge: accountExists ? "Verified UPI" : "Unverified UPI",
    risk_level: accountExists ? "low" : "high",
    summary: accountExists
      ? `Active UPI ID registered under ${accountName} (${bankName}).`
      : "This UPI ID could not be confirmed as an active bank account.",
    model_used: "fallback",
  };

  if (!GEMINI_KEYS.length) return fallbackAi;

  const totalKeys = GEMINI_KEYS.length;
  const startPointer = geminiPointer;
  geminiPointer = (geminiPointer + 1) % totalKeys;

  const prompt = [
    "You are a concise Indian UPI payment verification assistant.",
    "Return ONLY valid JSON with keys: badge (max 3 words), risk_level (low|medium|high), summary (1 short sentence under 18 words).",
    accountExists
      ? "The UPI account is VERIFIED and ACTIVE. Summarize the verified holder name and bank clearly."
      : "CRITICAL: account_exists is FALSE. This UPI ID does NOT exist or is inactive. You MUST set badge to 'Unverified UPI', risk_level to 'high', and warn NOT to send money. NEVER state that it is verified or active.",
    `Data: upi_id=${upiId}, account_name=${accountExists ? accountName || "N/A" : "N/A"}, bank_name=${bankName}, account_exists=${accountExists}.`,
  ].join("\n");

  for (let attempt = 0; attempt < totalKeys; attempt++) {
    const idx = (startPointer + attempt) % totalKeys;
    const cooldownUntil = keyCooldowns.get(idx) || 0;

    if (Date.now() < cooldownUntil) {
      continue; // Skip rate-limited key in cooldown
    }

    const apiKey = GEMINI_KEYS[idx];
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(
      GEMINI_MODEL
    )}:generateContent?key=${encodeURIComponent(apiKey)}`;

    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 10000);

      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: {
            responseMimeType: "application/json",
          },
        }),
      });
      clearTimeout(timer);

      if (res.status === 429) {
        keyCooldowns.set(idx, Date.now() + COOLDOWN_MS);
        console.warn(`[Gemini] Key #${idx + 1} rate limited (429). Cooling down 60s.`);
        continue;
      }

      if (!res.ok) {
        console.warn(`[Gemini] Key #${idx + 1} failed with HTTP ${res.status}. Switching key.`);
        continue;
      }

      const data = await res.json();
      const rawText = data?.candidates?.[0]?.content?.parts?.[0]?.text;
      if (!rawText) continue;

      const parsed = JSON.parse(rawText);

      // Hard guardrail: NEVER allow AI to mark a non-existent UPI ID as verified/low-risk
      if (!accountExists) {
        const rawSummary = String(parsed.summary || "").trim();
        const looksFalselyVerified =
          !rawSummary ||
          (/\b(verified|active|valid|registered|legitimate|safe to pay)\b/i.test(rawSummary) &&
            !/\b(not|unverified|no|invalid|inactive|cannot|could not|do not|don't)\b/i.test(
              rawSummary
            ));

        return {
          badge: "Unverified UPI",
          risk_level: "high",
          summary: looksFalselyVerified ? fallbackAi.summary : rawSummary,
          model_used: GEMINI_MODEL,
        };
      }

      return {
        badge: parsed.badge || fallbackAi.badge,
        risk_level: parsed.risk_level || fallbackAi.risk_level,
        summary: parsed.summary || fallbackAi.summary,
        model_used: GEMINI_MODEL,
      };
    } catch (err) {
      console.warn(`[Gemini] Key #${idx + 1} error: ${err.message}. Switching key.`);
    }
  }

  return fallbackAi;
}

// -------------------- IMB PRODUCTION VERIFICATION --------------------
async function verifyWithIMBProxied(upiId) {
  const startedAt = Date.now();
  imbProxyStats.totalCalls += 1;
  imbProxyStats.lastCallAt = new Date().toISOString();

  let lastErr = null;

  for (let attempt = 0; attempt <= IMB_PROXY_MAX_RETRIES; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), IMB_PROXY_TIMEOUT_MS);

    try {
      const response = await undiciFetch(IMB_API_URL, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-client-id": IMB_CLIENT_ID,
          "x-client-secret": IMB_CLIENT_SECRET,
        },
        dispatcher: imbProxyAgent,
        signal: controller.signal,
        body: JSON.stringify({ upi_id: upiId }),
      });

      const rawText = await response.text();
      let result;
      try {
        result = JSON.parse(rawText);
      } catch {
        throw new Error(`Invalid JSON from IMB (HTTP ${response.status})`);
      }

      const isSuccess =
        response.ok &&
        (result.response_code === 200 ||
          String(result.status || "").toLowerCase() === "success") &&
        result.data;

      if (!isSuccess) {
        if (isImbNotFoundResponse(response, result)) {
          imbProxyStats.succeeded += 1;
          imbProxyStats.lastLatencyMs = Date.now() - startedAt;
          imbProxyStats.lastError = null;
          return buildImbNotFoundPayload(result, upiId);
        }

        const apiErr = new Error(result.message || `IMB error HTTP ${response.status}`);
        apiErr.isImbApplicationError = true;
        throw apiErr;
      }

      imbProxyStats.succeeded += 1;
      imbProxyStats.lastLatencyMs = Date.now() - startedAt;
      imbProxyStats.lastError = null;
      return result;
    } catch (err) {
      lastErr = err;
      const detailedError = describeErrorChain(err);
      const canRetry =
        attempt < IMB_PROXY_MAX_RETRIES &&
        !err.isImbApplicationError &&
        isTransientProxyTransportError(err);

      if (canRetry) {
        imbProxyStats.retries += 1;
        console.warn(
          `[Proxy] Transient transport error for ${upiId} (${detailedError}). Retrying once...`
        );
        continue;
      }

      imbProxyStats.failed += 1;
      imbProxyStats.lastLatencyMs = Date.now() - startedAt;
      imbProxyStats.lastError = detailedError;
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  throw lastErr || new Error("IMB proxy request failed");
}

async function verifyWithIMB(upiId) {
  if (!IMB_CLIENT_ID || !IMB_CLIENT_SECRET) {
    throw new Error("IMB credentials missing");
  }

  if (imbProxyAgent) {
    return verifyWithIMBProxied(upiId);
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), IMB_TIMEOUT_MS);

  try {
    const response = await fetch(IMB_API_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-client-id": IMB_CLIENT_ID,
        "x-client-secret": IMB_CLIENT_SECRET,
      },
      signal: controller.signal,
      body: JSON.stringify({ upi_id: upiId }),
    });

    const rawText = await response.text();
    let result;
    try {
      result = JSON.parse(rawText);
    } catch {
      throw new Error("Invalid JSON from IMB");
    }

    const isSuccess =
      response.ok &&
      (result.response_code === 200 ||
        String(result.status || "").toLowerCase() === "success") &&
      result.data;

    if (!isSuccess) {
      if (isImbNotFoundResponse(response, result)) {
        return buildImbNotFoundPayload(result, upiId);
      }
      throw new Error(result.message || `IMB error HTTP ${response.status}`);
    }

    return result;
  } finally {
    clearTimeout(timer);
  }
}

// -------------------- CORE VERIFICATION PIPELINE --------------------
const UPI_REGEX = /^[a-zA-Z0-9._-]{2,256}@[a-zA-Z]{2,64}$/;
const UPI_ALPHANUM_HANDLE_REGEX = /^[a-zA-Z0-9._-]{2,256}@[a-zA-Z0-9]{2,64}$/;

async function processUpiVerification(normalizedUpi) {
  // 1. Check RAM Cache (backed by Firestore onSnapshot) — ignore poisoned/invalid entries
  if (upiCache.has(normalizedUpi)) {
    const cachedRecord = upiCache.get(normalizedUpi);
    if (isValidCachedRecord(cachedRecord)) {
      return { ...cachedRecord, cached: true };
    }
    console.warn(`[Cache] Ignoring invalid/poisoned cached entry for ${normalizedUpi}. Re-verifying...`);
  }

  // 1b. Check 30-Day Invalid UPI RAM Cache (0 IMB calls, 0 Gemini calls, 0 Firestore reads before 30 days)
  let hadExpiredInvalidEntry = false;
  if (invalidUpiCache.has(normalizedUpi)) {
    const cachedInvalid = invalidUpiCache.get(normalizedUpi);
    if (isInvalidEntryActive(cachedInvalid, Date.now())) {
      invalidCacheStats.cacheHits += 1;
      return {
        ...reconstructInvalidRecord(normalizedUpi, cachedInvalid),
        cached: true,
      };
    }
    hadExpiredInvalidEntry = true;
    invalidCacheStats.expiredRevalidations += 1;
    console.log(
      `[InvalidCache] 30-day TTL passed for ${normalizedUpi}. Running fresh live IMB verification...`
    );
  }

  // 2. Call IMB Production API
  const imbResponse = await verifyWithIMB(normalizedUpi);
  console.log(`[IMB Raw Response] ${normalizedUpi}:`, JSON.stringify(imbResponse));
  const imbData = imbResponse.data || {};
  const bankInfo = resolveBankDetails(normalizedUpi);

  const { accountExists, accountName } = evaluateImbVerification(
    imbResponse,
    imbData,
    normalizedUpi
  );

  // 3. Call Gemini 3.5 Flash-Lite (Round-Robin + Failover)
  const ai = await generateAiInsight({
    upiId: normalizedUpi,
    accountName,
    bankName: bankInfo.bank_name,
    accountExists,
  });

  const record = {
    success: true,
    status: accountExists ? "verified" : "not_found",
    upi_id: imbData.upi_id || normalizedUpi,
    account_exists: accountExists,
    account_name: accountName,
    bank_name: bankInfo.bank_name,
    bank_logo: bankInfo.bank_logo,
    handle: bankInfo.handle,
    imb_status: imbData.status || imbResponse.status || "",
    imb_note: imbData.note || "",
    request_id: imbData.request_id || imbResponse?.meta?.request_id || "",
    ai,
    verified_at: new Date().toISOString(),
  };

  // 4. Persist to single Firestore document (verified -> records, invalid -> 30-day invalid_records)
  if (accountExists) {
    await saveToCache(normalizedUpi, record);
    if (hadExpiredInvalidEntry || invalidUpiCache.has(normalizedUpi)) {
      await removeFromInvalidCache(normalizedUpi);
      invalidCacheStats.promotedToValid += 1;
    }
  } else {
    if (upiCache.has(normalizedUpi)) {
      await removeFromCache(normalizedUpi);
    }
    const savedInvalid = await saveToInvalidCache(normalizedUpi, record);
    record.cache_expires_at = new Date(savedInvalid.expires_at).toISOString();
  }

  return { ...record, cached: false };
}

// -------------------- ROUTES --------------------

// POST /api/verify-upi
app.post("/api/verify-upi", verifyAppSecret, async (req, res) => {
  const rawUpi = String(req.body?.upi_id || "").trim().toLowerCase();

  if (!UPI_REGEX.test(rawUpi) && !UPI_ALPHANUM_HANDLE_REGEX.test(rawUpi)) {
    return res.status(400).json({
      success: false,
      status: "invalid_upi",
      message: "Invalid UPI ID format",
    });
  }

  try {
    // In-flight deduplication so double-clicks never double-charge IMB
    let promise = inFlightRequests.get(rawUpi);
    if (!promise) {
      promise = processUpiVerification(rawUpi).finally(() => {
        inFlightRequests.delete(rawUpi);
      });
      inFlightRequests.set(rawUpi, promise);
    }

    const payload = await promise;
    return res.status(200).json(payload);
  } catch (err) {
    console.error(`[Verify Failed] ${rawUpi}:`, describeErrorChain(err));
    return res.status(502).json({
      success: false,
      status: "response failed",
      message: "response failed",
    });
  }
});

// Live IMB Proxy Outbound IP Diagnostic (Never exposes credentials)
app.get("/api/proxy-check", verifyAppSecret, async (req, res) => {
  if (!imbProxyAgent) {
    return res.status(200).json({
      ok: false,
      proxy_enabled: false,
      message: "IMB proxy agent is not active",
    });
  }

  const startedAt = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12000);

  try {
    const ipRes = await undiciFetch("https://api.ipify.org?format=json", {
      method: "GET",
      dispatcher: imbProxyAgent,
      signal: controller.signal,
    });
    const ipData = await ipRes.json();

    return res.status(200).json({
      ok: true,
      proxy_enabled: true,
      configured_exit_ip: imbProxyStats.exitIp,
      detected_exit_ip: ipData.ip || null,
      ip_matches: ipData.ip === imbProxyStats.exitIp,
      latency_ms: Date.now() - startedAt,
      stats: {
        total_calls: imbProxyStats.totalCalls,
        succeeded: imbProxyStats.succeeded,
        failed: imbProxyStats.failed,
        retries: imbProxyStats.retries,
        last_latency_ms: imbProxyStats.lastLatencyMs,
        last_error: imbProxyStats.lastError,
      },
    });
  } catch (err) {
    return res.status(502).json({
      ok: false,
      proxy_enabled: true,
      configured_exit_ip: imbProxyStats.exitIp,
      error: describeErrorChain(err),
      latency_ms: Date.now() - startedAt,
    });
  } finally {
    clearTimeout(timer);
  }
});

// Lightweight ping for UptimeRobot / cron-job.org
app.get("/ping", (req, res) => {
  res.status(200).json({
    ok: true,
    uptime_seconds: Math.floor((Date.now() - SERVER_START_TIME) / 1000),
    cached_upis: upiCache.size,
    cached_invalid_upis: invalidUpiCache.size,
    invalid_cache_ttl_days: INVALID_CACHE_TTL_DAYS,
    invalid_cache_hits: invalidCacheStats.cacheHits,
    invalid_cache_total_purged: invalidCacheStats.totalPurged,
    invalid_cache_last_purge_at: invalidCacheStats.lastPurgeAt,
    imb_proxy_enabled: imbProxyStats.enabled,
    imb_proxy_ip: imbProxyStats.exitIp,
  });
});

// Dark-Mode Mobile-Friendly Health Dashboard
app.get("/", (req, res) => {
  const uptimeSec = Math.floor((Date.now() - SERVER_START_TIME) / 1000);
  const hrs = Math.floor(uptimeSec / 3600);
  const mins = Math.floor((uptimeSec % 3600) / 60);
  const secs = uptimeSec % 60;
  const uptimeStr = `${hrs}h ${mins}m ${secs}s`;

  const istTime = new Date().toLocaleString("en-IN", {
    timeZone: "Asia/Kolkata",
    dateStyle: "medium",
    timeStyle: "medium",
  });

  const imbReady = Boolean(IMB_CLIENT_ID && IMB_CLIENT_SECRET);
  const activeCooldowns = Array.from(keyCooldowns.values()).filter((t) => t > Date.now()).length;
  const proxyLatencyStr =
    imbProxyStats.lastLatencyMs !== null ? `${imbProxyStats.lastLatencyMs}ms` : "Idle";
  const lastPurgeStr = invalidCacheStats.lastPurgeAt
    ? new Date(invalidCacheStats.lastPurgeAt).toLocaleDateString("en-IN", {
        timeZone: "Asia/Kolkata",
        day: "numeric",
        month: "short",
      })
    : "Clean";

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>UPI Verify Gateway • Status</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0b0f17;
      color: #e5e7eb;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }
    .card {
      width: 100%;
      max-width: 460px;
      background: #121826;
      border: 1px solid #1f2937;
      border-radius: 18px;
      padding: 24px;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.5);
    }
    .header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 20px;
    }
    .title { font-size: 18px; font-weight: 700; color: #f9fafb; }
    .subtitle { font-size: 12px; color: #9ca3af; margin-top: 2px; }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      background: rgba(16, 185, 129, 0.14);
      color: #34d399;
      border: 1px solid rgba(16, 185, 129, 0.35);
      padding: 5px 10px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.4px;
    }
    .dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: #10b981;
      box-shadow: 0 0 8px #10b981;
    }
    .grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 12px;
      margin-bottom: 16px;
    }
    .stat {
      background: #0d1320;
      border: 1px solid #1f2937;
      border-radius: 12px;
      padding: 14px;
    }
    .label { font-size: 11px; color: #9ca3af; text-transform: uppercase; letter-spacing: 0.5px; }
    .value { font-size: 16px; font-weight: 700; color: #f3f4f6; margin-top: 6px; }
    .ok { color: #34d399; }
    .warn { color: #fbbf24; }
    .footer {
      border-top: 1px solid #1f2937;
      padding-top: 14px;
      display: flex;
      justify-content: space-between;
      font-size: 11px;
      color: #6b7280;
    }
  </style>
</head>
<body>
  <div class="card">
    <div class="header">
      <div>
        <div class="title">UPI Verify Gateway</div>
        <div class="subtitle">${IMB_MERCHANT_CODE || "Production Engine"} • ${GEMINI_MODEL}</div>
      </div>
      <div class="badge"><span class="dot"></span>OPERATIONAL</div>
    </div>

    <div class="grid">
      <div class="stat">
        <div class="label">IMB Gateway</div>
        <div class="value ${imbReady ? "ok" : "warn"}">${imbReady ? "Production Ready" : "Keys Missing"}</div>
      </div>
      <div class="stat">
        <div class="label">Firestore Sync</div>
        <div class="value ${firestoreConnected ? "ok" : "warn"}">${firestoreConnected ? "Live Snapshot" : "RAM Only"}</div>
      </div>
      <div class="stat">
        <div class="label">IMB Proxy Route</div>
        <div class="value ${imbProxyStats.enabled ? "ok" : "warn"}">${imbProxyStats.enabled ? imbProxyStats.exitIp : "Direct Mode"}</div>
      </div>
      <div class="stat">
        <div class="label">Proxy Calls</div>
        <div class="value">${imbProxyStats.totalCalls} (${proxyLatencyStr})</div>
      </div>
      <div class="stat">
        <div class="label">Cached UPIs</div>
        <div class="value">${upiCache.size}</div>
      </div>
      <div class="stat">
        <div class="label">Invalid Cache (${INVALID_CACHE_TTL_DAYS}d)</div>
        <div class="value">${invalidUpiCache.size} (${invalidCacheStats.cacheHits} hits)</div>
      </div>
      <div class="stat">
        <div class="label">30d Auto-Purge</div>
        <div class="value ${invalidFirestoreConnected ? "ok" : "warn"}">${lastPurgeStr} (${invalidCacheStats.totalPurged})</div>
      </div>
      <div class="stat">
        <div class="label">Gemini Key Pool</div>
        <div class="value">${GEMINI_KEYS.length} Keys (Ptr #${GEMINI_KEYS.length ? geminiPointer + 1 : 0})</div>
      </div>
      <div class="stat">
        <div class="label">Keys in Cooldown</div>
        <div class="value">${activeCooldowns}</div>
      </div>
      <div class="stat">
        <div class="label">Uptime</div>
        <div class="value">${uptimeStr}</div>
      </div>
    </div>

    <div class="footer">
      <span>POST /api/verify-upi</span>
      <span>${istTime} IST</span>
    </div>
  </div>
</body>
</html>`;

  res.status(200).send(html);
});

const server = app.listen(PORT, () => {
  console.log(
    `Server running on port ${PORT} | Gemini keys: ${GEMINI_KEYS.length} | Model: ${GEMINI_MODEL} | IMB Proxy: ${
      imbProxyStats.enabled ? imbProxyStats.exitIp : "Direct"
    }`
  );
});

// Cleanly close proxy pool sockets when Render spins down or redeploys
function shutdownGracefully(signal) {
  console.log(`[Server] Received ${signal}. Closing server and proxy pool...`);
  if (invalidPurgeTimer) {
    clearInterval(invalidPurgeTimer);
    invalidPurgeTimer = null;
  }
  server.close(async () => {
    if (imbProxyAgent) {
      try {
        await imbProxyAgent.close();
      } catch {}
    }
    process.exit(0);
  });
}

process.on("SIGTERM", () => shutdownGracefully("SIGTERM"));
process.on("SIGINT", () => shutdownGracefully("SIGINT"));
