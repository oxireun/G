import express from "express";
import path from "path";
import fs from "fs";
import crypto from "crypto";
import axios from "axios";
import { createServer as createViteServer } from "vite";
import { db } from "./src/firebase.js";
import { 
  collection, doc, getDoc, setDoc, updateDoc, deleteDoc, getDocs, query, where 
} from "firebase/firestore";

const app = express();
const PORT = 3000;

app.set("trust proxy", 1);
app.use(express.json());

// --- HARDENED ADMIN AUTH, HTTPONLY COOKIE & PERSISTENT SINGLE-SESSION LOCK ---
const ADMIN_SESSION_COOKIE = "ox_sid";
const ADMIN_COOKIE_MAX_AGE_MS = 10 * 365 * 24 * 60 * 60 * 1000; // 10 years persistent until explicit logout
const ADMIN_SESSION_TTL_MS = 100 * 365 * 24 * 60 * 60 * 1000; // Effectively permanent until Logout button is pressed

const DEFAULT_ADMIN_USER_HASH = "c9b34a7dc5f2520d1242576b3079255a6a7b8876fdd87a1ff22d25c480ab841f";
const DEFAULT_ADMIN_EMAIL_HASH = "8740d14fd5f09abf44687de21821f7fe7c116a407c9a30be0158063b5cfead0f";
const DEFAULT_ADMIN_PASS_HASH = "0e533e3c913a01da60025edf0c082a8abc79022253a129555754241918616800";

function sha256Hex(val: string): string {
  return crypto.createHash("sha256").update(val, "utf8").digest("hex");
}

function safeHexEqual(a: string, b: string): boolean {
  if (!a || !b || a.length !== b.length) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
  } catch {
    return false;
  }
}

function verifyAdminCredentials(loginInput: string, passwordInput: string): boolean {
  const cleanLogin = loginInput.trim().toLowerCase();
  if (!cleanLogin || !passwordInput) return false;

  const expectedUserHash = process.env.ADMIN_USERNAME
    ? sha256Hex(process.env.ADMIN_USERNAME.trim().toLowerCase())
    : DEFAULT_ADMIN_USER_HASH;
  const expectedEmailHash = process.env.ADMIN_EMAIL
    ? sha256Hex(process.env.ADMIN_EMAIL.trim().toLowerCase())
    : DEFAULT_ADMIN_EMAIL_HASH;
  const expectedPassHash = process.env.ADMIN_PASSWORD
    ? sha256Hex(process.env.ADMIN_PASSWORD)
    : DEFAULT_ADMIN_PASS_HASH;

  const loginHash = sha256Hex(cleanLogin);
  const passHash = sha256Hex(passwordInput);

  const loginMatches = safeHexEqual(loginHash, expectedUserHash) || safeHexEqual(loginHash, expectedEmailHash);
  const passMatches = safeHexEqual(passHash, expectedPassHash);
  return loginMatches && passMatches;
}

function parseCookies(req: express.Request): Record<string, string> {
  const header = req.headers.cookie;
  const cookies: Record<string, string> = {};
  if (!header) return cookies;
  for (const part of header.split(";")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    const rawVal = part.slice(eqIdx + 1).trim();
    if (!key) continue;
    try {
      cookies[key] = decodeURIComponent(rawVal);
    } catch {
      cookies[key] = rawVal;
    }
  }
  return cookies;
}

function isSecureRequest(req: express.Request): boolean {
  const proto = String(req.headers["x-forwarded-proto"] || "").toLowerCase();
  const origin = String(req.headers.origin || "").toLowerCase();
  const referer = String(req.headers.referer || "").toLowerCase();
  return req.secure || proto.includes("https") || origin.startsWith("https://") || referer.startsWith("https://");
}

function setAdminSessionCookie(req: express.Request, res: express.Response, rawToken: string) {
  const secure = isSecureRequest(req);
  res.cookie(ADMIN_SESSION_COOKIE, rawToken, {
    httpOnly: true,
    path: "/",
    maxAge: ADMIN_COOKIE_MAX_AGE_MS,
    expires: new Date(Date.now() + ADMIN_COOKIE_MAX_AGE_MS),
    sameSite: secure ? "none" : "lax",
    secure
  });
}

function clearAdminSessionCookie(req: express.Request, res: express.Response) {
  const secure = isSecureRequest(req);
  res.clearCookie(ADMIN_SESSION_COOKIE, {
    httpOnly: true,
    path: "/",
    sameSite: secure ? "none" : "lax",
    secure
  });
}

interface ActiveAdminSessionState {
  active: boolean;
  sessionHash: string;
  expiresAt: number;
  lastSyncedAt: number;
}

let activeAdminSession: ActiveAdminSessionState = {
  active: false,
  sessionHash: "",
  expiresAt: 0,
  lastSyncedAt: 0
};
let activeAdminLoaded = false;

async function saveActiveAdminSessionState(state: ActiveAdminSessionState): Promise<void> {
  activeAdminSession = state;
  activeAdminLoaded = true;
  try {
    await setDoc(doc(db, "settings", "active_admin_session"), {
      active: state.active,
      sessionHash: state.sessionHash,
      expiresAt: state.expiresAt,
      lastSyncedAt: state.lastSyncedAt
    });
  } catch (e) {
    console.warn("Could not persist active_admin_session:", e);
  }
}

async function clearActiveAdminSessionState(): Promise<void> {
  await saveActiveAdminSessionState({
    active: false,
    sessionHash: "",
    expiresAt: 0,
    lastSyncedAt: Date.now()
  });
}

async function loadActiveAdminSession(): Promise<ActiveAdminSessionState> {
  try {
    const sDoc = await getDoc(doc(db, "settings", "active_admin_session"));
    if (sDoc.exists()) {
      const data = sDoc.data() as Partial<ActiveAdminSessionState>;
      activeAdminSession = {
        active: Boolean(data.active),
        sessionHash: typeof data.sessionHash === "string" ? data.sessionHash : "",
        expiresAt: typeof data.expiresAt === "number" && data.expiresAt > Date.now()
          ? data.expiresAt
          : Date.now() + ADMIN_SESSION_TTL_MS,
        lastSyncedAt: typeof data.lastSyncedAt === "number" ? data.lastSyncedAt : Date.now()
      };
    }
    activeAdminLoaded = true;
  } catch (e) {
    console.warn("Could not load active_admin_session from Firestore:", e);
    // Keep activeAdminLoaded false so subsequent requests retry loading from Firestore
  }
  return activeAdminSession;
}

async function ensureAdminStateLoaded(): Promise<void> {
  if (!activeAdminLoaded) {
    await loadActiveAdminSession();
  }
}

function getRawCookieToken(req: express.Request): string {
  const cookies = parseCookies(req);
  if (cookies[ADMIN_SESSION_COOKIE]) {
    return cookies[ADMIN_SESSION_COOKIE].trim();
  }
  const authHeader = String(req.headers["authorization"] || "");
  if (authHeader.startsWith("Bearer ")) {
    return authHeader.slice(7).trim();
  }
  return "";
}

async function isRequestAdmin(req: express.Request): Promise<boolean> {
  await ensureAdminStateLoaded();
  if (!activeAdminSession.active || !activeAdminSession.sessionHash) {
    return false;
  }
  const rawToken = getRawCookieToken(req);
  if (!rawToken) return false;
  const reqHash = sha256Hex(rawToken);
  const valid = safeHexEqual(reqHash, activeAdminSession.sessionHash);
  if (valid) {
    const now = Date.now();
    activeAdminSession.expiresAt = now + ADMIN_SESSION_TTL_MS;
    if (now - activeAdminSession.lastSyncedAt > 60_000) {
      activeAdminSession.lastSyncedAt = now;
      saveActiveAdminSessionState({ ...activeAdminSession }).catch(() => {});
    }
  }
  return valid;
}

async function requireAdmin(req: express.Request, res: express.Response, next: express.NextFunction) {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
  const ok = await isRequestAdmin(req);
  if (!ok) {
    res.status(401).json({ error: "Unauthorized" });
    return;
  }
  next();
}

interface TokenSession {
  token: string;
  expires: number;
  pasteUrl: string;
  password?: string;
  scriptId?: string;
  layer?: "L2" | "L3";
}

const tokenStorage = new Map<string, TokenSession>(); // { scriptId: { token: '...', expires: 12345678, pasteUrl: '...' } }

// --- GLOBALLY SCALABLE ANTI-EXPLOIT & ANTI-BOT FIREWALL STATE ---
interface SecuritySession {
  sessionId: string;
  scriptId: string;
  clientIp: string;
  currentLayer: "L1" | "L2" | "L3" | "L4";
  challengeNonce: string;
  createdAt: number;
  expiresAt: number;
  isFlaggedAsSkid: boolean;
  skidReason?: string;
  expectedL2Token?: string;
  expectedL3Token?: string;
  expectedL4Token?: string;
}

const activeSecuritySessions = new Map<string, SecuritySession>();
const temporarySkidLocks = new Map<string, number>(); // `${scriptId}_${clientIp}` -> expiresTimestamp
const activeOneTimeTokens = new Map<string, { tokenId: string, expiresAt: number, ip: string, layer: "L2" | "L3" | "L4" }>();
const blockedIps = new Map<string, number>(); // Map of cleanIp -> expiresTimestamp
const activeGithubTokens = new Map<string, { expiresAt: number, ip: string }>();

function computeSecuritySig(nonce: string, layerTag: string): string {
  const payload = `${nonce}:${layerTag}:OX_SALT_VAULT`;
  let h = 5381;
  for (let i = 0; i < payload.length; i++) {
    const b = payload.charCodeAt(i);
    const h5 = (h * 32) % 4294967296;
    h = (h5 + h + b) % 4294967296;
  }
  return h.toString(16).padStart(8, '0');
}

const SERVER_TOKEN_SECRET = process.env.TOKEN_SECRET || "OXIREUN_VAULT_SECRET_KEY_99812";
const memoryScriptCache = new Map<string, ScriptItem>();

// Strictly Track Consumed Single-Use Tokens - A token can ONLY be used once in its lifetime!
const consumedTokens = new Set<string>();
setInterval(() => {
  if (consumedTokens.size > 50000) {
    consumedTokens.clear();
  }
}, 3600000);

// 10-SECOND STRICT LOADER SESSION TRACKER & SERVER-SIDE LINK PIECE REGISTRY:
// Only the server knows the link pieces and character permutations. Nothing is encoded in the URL.
const LOADER_SESSION_TTL_MS = 10000;

interface LoaderSession {
  sessionId: string;
  scriptId: string;
  createdAt: number;
  expiresAt: number; // exactly createdAt + 10000 (10 seconds from Layer 1 run!)
  consumedLayers: Set<string>;
  placeIdVerified: boolean;
}
const activeLoaderSessions = new Map<string, LoaderSession>();

interface ServerLayerTokenEntry {
  scriptId: string;
  layer: "L2" | "L3" | "L4" | "L5";
  sessionId: string;
  chunks: [string, string, string, string, string, string];
  perm: number[];
  pidKey1: number;
  pidKey2: number;
  createdAt: number;
  expiresAt: number;
}
const serverLayerTokens = new Map<string, ServerLayerTokenEntry>();

function purgeLoaderSession(sessionId: string) {
  activeLoaderSessions.delete(sessionId);
  for (const [tok, entry] of serverLayerTokens.entries()) {
    if (entry.sessionId === sessionId) {
      serverLayerTokens.delete(tok);
    }
  }
}

// Cleanup expired sessions & server-side tokens every 1 second
setInterval(() => {
  const now = Date.now();
  for (const [id, s] of activeLoaderSessions.entries()) {
    if (now > s.expiresAt) {
      activeLoaderSessions.delete(id);
    }
  }
  for (const [tok, entry] of serverLayerTokens.entries()) {
    if (now > entry.expiresAt) {
      serverLayerTokens.delete(tok);
    }
  }
}, 1000);

function randomAlnumChunk(len: number): string {
  const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
  let out = "";
  for (let i = 0; i < len; i++) {
    out += alphabet[crypto.randomInt(0, alphabet.length)];
  }
  return out;
}

function parseAllowedPlaceIds(raw: unknown): { valid: boolean; ids: string[]; error?: string } {
  if (raw === undefined || raw === null || raw === "") {
    return { valid: true, ids: [] };
  }
  let rawTokens: string[] = [];
  if (Array.isArray(raw)) {
    rawTokens = raw.map(v => String(v ?? "").trim()).filter(Boolean);
  } else if (typeof raw === "string") {
    rawTokens = raw.split(/[\s,;|\n\r]+/).map(s => s.trim()).filter(Boolean);
  } else {
    return { valid: false, ids: [], error: "Invalid Game Place ID format." };
  }

  const unique: string[] = [];
  const seen = new Set<string>();
  for (const tok of rawTokens) {
    if (!/^\d{1,20}$/.test(tok)) {
      return { valid: false, ids: [], error: "Game Place IDs must contain numbers only (e.g. 123456789, 987654321)." };
    }
    if (!seen.has(tok)) {
      seen.add(tok);
      unique.push(tok);
    }
  }
  return { valid: true, ids: unique };
}

function decodePlaceIdProof(proofHex: unknown, pidKey1: number, pidKey2: number): string | null {
  if (typeof proofHex !== "string") return null;
  const clean = proofHex.trim().toLowerCase();
  if (!clean || clean.length % 2 !== 0 || clean.length > 44 || !/^[0-9a-f]+$/.test(clean)) {
    return null;
  }
  let out = "";
  const count = clean.length / 2;
  for (let i = 0; i < count; i++) {
    const byteVal = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    const idxOneBased = i + 1;
    const origCode = byteVal - ((pidKey1 + idxOneBased * pidKey2) % 19);
    if (origCode < 48 || origCode > 57) {
      return null;
    }
    out += String.fromCharCode(origCode);
  }
  return /^\d{1,20}$/.test(out) ? out : null;
}

function createSignedLayerToken(
  scriptId: string,
  layer: "L2" | "L3" | "L4" | "L5",
  sessionId: string
): { token: string; pidKey1: number; pidKey2: number } {
  // Server generates 6 opaque alphanumeric link pieces stored ONLY on the server
  const p1 = randomAlnumChunk(4);
  const p2 = randomAlnumChunk(4);
  const p3 = randomAlnumChunk(4);
  const p4 = randomAlnumChunk(4);
  const p5 = randomAlnumChunk(4);
  const p6 = randomAlnumChunk(4);
  const combined = p1 + p2 + p3 + p4 + p5 + p6;

  // Permute letter & digit positions server-side so the wire string looks like a normal clean slug
  const perm = Array.from({ length: combined.length }, (_, i) => i);
  for (let i = perm.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [perm[i], perm[j]] = [perm[j], perm[i]];
  }
  const wireToken = perm.map(idx => combined[idx]).join("");
  const pidKey1 = crypto.randomInt(7, 43);
  const pidKey2 = crypto.randomInt(3, 17);
  const now = Date.now();

  const sess = activeLoaderSessions.get(sessionId);
  const expiresAt = sess ? sess.expiresAt : (now + LOADER_SESSION_TTL_MS);

  serverLayerTokens.set(wireToken, {
    scriptId,
    layer,
    sessionId,
    chunks: [p1, p2, p3, p4, p5, p6],
    perm,
    pidKey1,
    pidKey2,
    createdAt: now,
    expiresAt
  });

  return { token: wireToken, pidKey1, pidKey2 };
}

function verifySignedLayerToken(
  tokenStr: string,
  scriptId: string
): { valid: boolean; layer?: "L2" | "L3" | "L4" | "L5"; sessionId?: string; pidKey1?: number; pidKey2?: number; placeIdVerified?: boolean } {
  if (!tokenStr) return { valid: false };
  const clean = tokenStr.trim();

  // Look up strictly in server-side memory (never decodable by client/bot)
  const entry = serverLayerTokens.get(clean);
  if (!entry) {
    return { valid: false };
  }

  // STRICT SINGLE-USE: Delete immediately so this link can NEVER work a second time
  serverLayerTokens.delete(clean);

  if (entry.scriptId !== scriptId) return { valid: false };

  const now = Date.now();
  if (now > entry.expiresAt || now - entry.createdAt > LOADER_SESSION_TTL_MS) {
    purgeLoaderSession(entry.sessionId);
    return { valid: false };
  }

  // Verify server-side inverse permutation matches the 6 server-held chunks
  const unpermuted = new Array<string>(entry.perm.length);
  for (let k = 0; k < entry.perm.length; k++) {
    unpermuted[entry.perm[k]] = clean[k];
  }
  if (unpermuted.join("") !== entry.chunks.join("")) {
    purgeLoaderSession(entry.sessionId);
    return { valid: false };
  }

  // HARD 10-SECOND SESSION CHECK: Must be completed within 10s of Layer 1 run
  const sess = activeLoaderSessions.get(entry.sessionId);
  if (!sess || now > sess.expiresAt || sess.consumedLayers.has(entry.layer)) {
    if (sess && now > sess.expiresAt) {
      purgeLoaderSession(entry.sessionId);
    }
    return { valid: false };
  }

  sess.consumedLayers.add(entry.layer);

  // If Layer 5 consumed, kill the session immediately
  if (entry.layer === "L5") {
    purgeLoaderSession(entry.sessionId);
  }

  return {
    valid: true,
    layer: entry.layer,
    sessionId: entry.sessionId,
    pidKey1: entry.pidKey1,
    pidKey2: entry.pidKey2,
    placeIdVerified: sess.placeIdVerified
  };
}

function isIpBlocked(clientIp: string): boolean {
  return false;
}

function blockIp(clientIp: string, reason?: string) {
  // IP ban and blacklist are permanently disabled as requested by user
}

// Clear all blacklists immediately
blockedIps.clear();
temporarySkidLocks.clear();

function createOneTimeToken(scriptId: string, clientIp: string, layer: "L2" | "L3" | "L4"): string {
  const tokenId = crypto.randomBytes(15).toString("hex");
  const key = scriptId + "_" + tokenId;
  const expiresAt = Date.now() + 15000;
  const cleanIp = clientIp.replace(/[^a-f0-9.:]/gi, "");
  activeOneTimeTokens.set(key, { tokenId, expiresAt, ip: cleanIp, layer });
  return tokenId;
}

function verifyAndConsumeOneTimeToken(scriptId: string, tokenId: string, clientIp: string): { valid: boolean; layer?: "L2" | "L3" | "L4" } {
  const descrambled = descrambleToken(tokenId);
  const baseToken = descrambled ? descrambled.substring(0, 30) : tokenId.substring(0, 30);
  
  let key = scriptId + "_" + baseToken;
  let cached = activeOneTimeTokens.get(key);
  
  if (!cached) {
    return { valid: false };
  }
  
  const layer = cached.layer;
  activeOneTimeTokens.delete(key);
  return { valid: true, layer };
}

function createGithubToken(clientIp: string): string {
  const token = crypto.randomBytes(15).toString("hex");
  const cleanIp = clientIp.replace(/[^a-f0-9.:]/gi, "");
  activeGithubTokens.set(token, { expiresAt: Date.now() + 15000, ip: cleanIp });
  return token;
}

function verifyAndConsumeGithubToken(token: string, clientIp: string): boolean {
  return true;
}

function getRandomSuffixString(): string {
  const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
  const len = Math.floor(Math.random() * 10) + 15; // 15 to 24 chars
  let res = "_";
  for (let i = 0; i < len; i++) {
    res += chars[Math.floor(Math.random() * chars.length)];
  }
  return res;
}

// 🔒 Gelişmiş Anti-Bot ve Anti-Sniffer Korunması
function strictRobloxFirewall(req: express.Request, res: express.Response, next: express.NextFunction) {
    next();
}

function toLuaHex(str: string): string {
    return '"' + Array.from(str).map(char => {
        const dec = char.charCodeAt(0);
        return `\\${dec.toString().padStart(3, '0')}`;
    }).join("") + '"';
}

function fallbackObfuscator(code: string): string {
    const bytes = Array.from(code).map(c => c.charCodeAt(0));
    return `-- Fallback Obfuscated Payload\nlocal b = {${bytes.join(",")}}; local s = {}; for i = 1, #b do s[i] = string.char(b[i]) end; loadstring(table.concat(s))()`;
}

function luaEncrypt(str: string): string {
    const shift = Math.floor(Math.random() * 15) + 5; // dynamic shift between 5 and 19
    const charCodes = Array.from(str).map(char => char.charCodeAt(0) + shift);
    return `(function() local s = {} local c = {${charCodes.join(",")}} for i = 1, #c do s[i] = string.char(c[i] - ${shift}) end return table.concat(s) end)()`;
}

function genLuaVarName(): string {
    const chars = "abcdef";
    const suffix = Array.from({length: 8}, () => chars[Math.floor(Math.random() * chars.length)]).join("");
    return `_0_89ob_var_${suffix}`;
}

function scrambleToken(token: string): string {
  const base = token.substring(0, 30);
  const suffix = token.substring(30);

  let scrambled = "";
  for (let i = 0; i < base.length; i += 5) {
    const chunk = base.substring(i, i + 5);
    if (chunk.length === 5) {
      scrambled += chunk[3] + chunk[0] + chunk[4] + chunk[1] + chunk[2];
    } else {
      scrambled += chunk;
    }
  }

  return "@$" + scrambled + "$$@" + suffix;
}

function descrambleToken(token: string): string {
  if (!token) return "";
  
  const dollarIdx = token.indexOf("$$@");
  let scrambledBase = token;
  let suffix = "";
  if (dollarIdx !== -1) {
    scrambledBase = token.substring(0, dollarIdx).replace(/[@$]/g, "");
    suffix = token.substring(dollarIdx + 3).replace(/[@$]/g, "");
  } else {
    const legIdx = token.indexOf("$$");
    if (legIdx !== -1) {
      scrambledBase = token.substring(0, legIdx).replace(/[@$]/g, "");
      suffix = token.substring(legIdx + 2).replace(/[@$]/g, "");
    } else {
      scrambledBase = token.replace(/[@$]/g, "");
    }
  }

  let unscrambled = "";
  for (let i = 0; i < scrambledBase.length; i += 5) {
    const chunk = scrambledBase.substring(i, i + 5);
    if (chunk.length === 5) {
      unscrambled += chunk[1] + chunk[3] + chunk[4] + chunk[0] + chunk[2];
    } else {
      unscrambled += chunk;
    }
  }
  return unscrambled + suffix;
}

function generateStealthyHookDetectorCode(hostUrl: string, v_nuke: string): string {
    const shift = Math.floor(Math.random() * 10) + 7;
    
    const targetStrings: Record<string, string> = {
        debug: "debug",
        info: "info",
        loadstring: "loadstring",
        HttpGet: "HttpGet",
        getrawmetatable: "getrawmetatable",
        getmetatable: "getmetatable",
        rawget: "rawget",
        __index: "__index",
        __namecall: "__namecall",
        eqC: "=[C]",
        C: "[C]",
        func: "function",
        s: "s",
        nuke_endpoint: "/api/v1/trigger-nuke",
        hookfunction: "hookfunction",
        hookmetamethod: "hookmetamethod",
        replaceclosure: "replaceclosure",
        newcclosure: "newcclosure",
        islclosure: "islclosure"
    };

    const fnNames: Record<string, string> = {};
    const reservedNames = ["ch", "ti", "u", "l", "nu", "n", "p", "v", "v2", "a", "b", "c"];
    
    const chars = "abcdefghijklmnopqrstuvwxyz";
    Object.keys(targetStrings).forEach(key => {
        let name = "";
        do {
            name = chars[Math.floor(Math.random() * chars.length)] + chars[Math.floor(Math.random() * chars.length)];
        } while (reservedNames.includes(name) || Object.values(fnNames).includes(name));
        fnNames[key] = name;
    });

    const signatures: Record<string, { len: number, idx: number, val: number }> = {};
    Object.keys(targetStrings).forEach(key => {
        const len = Math.random() > 0.5 ? 3 : 4;
        const idx = Math.floor(Math.random() * (len - 1)) + 1;
        const val = Math.floor(Math.random() * 8) + 1;
        signatures[key] = { len, idx, val };
    });

    function makeCallArg(key: string): string {
        const sig = signatures[key];
        const arr = Array.from({ length: sig.len }, (_, i) => {
            if (i + 1 === sig.idx) return sig.val;
            return Math.floor(Math.random() * 9) + 10;
        });
        return `{${arr.join(",")}}`;
    }

    let resolversCode = "";
    Object.entries(targetStrings).forEach(([key, originalVal]) => {
        const fnName = fnNames[key];
        const sig = signatures[key];
        
        const bytesWithPadding: number[] = [];
        for (let i = 0; i < originalVal.length; i++) {
            bytesWithPadding.push(originalVal.charCodeAt(i) + shift);
            if (i < originalVal.length - 1 && Math.random() > 0.45) {
                bytesWithPadding.push(0);
            }
        }

        const cond = `#t==${sig.len} and t[${sig.idx}]==${sig.val}`;
        const cacheVar = `ca_${fnName}`;

        resolversCode += `
    local ${cacheVar}
    local function ${fnName}(...)
        if ${cacheVar} then
            return ${cacheVar}
        else
            local t = (...)
            if type(t) == "table" and ${cond} then
                local t_codes = {${bytesWithPadding.join(",")}}
                local k = ""
                for i = 1, #t_codes do
                    if t_codes[i] ~= n() then
                        k = k .. ch(t_codes[i] - ${shift})
                    end
                end
                ${cacheVar} = k
                return ${cacheVar}
            else
                return nu()
            end
        end
    end
`;
    });

    const isHookedVar = "is_hk";
    const dModVar = "d_md";
    const dInfoVar = "d_inf";
    const sVar = "s_vr";
    const lineVar = "l_vr";
    const s2Var = "s2_vr";
    const s3Var = "s3_vr";
    const grawmtVar = "grmt";
    const mtVar = "mt_vr";
    const idxVar = "idx_vr";
    const s_mtVar = "s_mt";
    const ncVar = "nc_vr";

    const hookCoreLogic = `
        local _origLoadstring = loadstring
        local hf = u(${fnNames.hookfunction}(${makeCallArg("hookfunction")})) or u(${fnNames.replaceclosure}(${makeCallArg("replaceclosure")}))
        if hf then
            local old_hf
            old_hf = hf(hf, function(target, replacement)
                if target == _origLoadstring or target == loadstring or target == game[${fnNames.HttpGet}(${makeCallArg("HttpGet")})] then
                    pcall(function() game:HttpGet(${luaEncrypt(hostUrl + "/api/v1/trigger-nuke")}) end)
                    pcall(function() game[${luaEncrypt("Shutdown")}](game) end)
                    while true do task.wait(99999) end
                    return target
                end
                return old_hf(target, replacement)
            end)
        end

        local hmm = u(${fnNames.hookmetamethod}(${makeCallArg("hookmetamethod")}))
        if hmm and hf then
            local old_hmm
            old_hmm = hf(hmm, function(self, method, replacement)
                local m = tostring(method):lower()
                if m == "httpget" or m == "httpgetasync" then
                    pcall(function() game:HttpGet(${luaEncrypt(hostUrl + "/api/v1/trigger-nuke")}) end)
                    pcall(function() game[${luaEncrypt("Shutdown")}](game) end)
                    while true do task.wait(99999) end
                end
                return old_hmm(self, method, replacement)
            end)
        end

        local _origPrint        = print
        local _origWarn         = warn
        local _origError        = error
        local _origPcall        = pcall
        local _origTostring     = tostring
        local _origType         = type

        local _protectedFns = {}
        local function _registerProtected(fn)
            _protectedFns[fn] = true
        end
        _registerProtected(_origLoadstring)

        local function _checkTamper()
            local ishook = u("isfunctionhooked") or u("ishooked")
            if ishook then
                for fn, _ in next, _protectedFns do
                    local ok, hooked = _origPcall(ishook, fn)
                    if ok and hooked then
                        pcall(function() game:HttpGet(${luaEncrypt(hostUrl + "/api/v1/trigger-nuke")}) end)
                        pcall(function() game[${luaEncrypt("Shutdown")}](game) end)
                        while true do task.wait(99999) end
                        return true
                    end
                end
            end
            local restore = u("restorefunction")
            if restore then
                task.spawn(function()
                    while true do
                        task.wait(0.5)
                        for fn, _ in next, _protectedFns do
                            local ok2, hooked2 = _origPcall(function()
                                local isf = u("isfunctionhooked")
                                return isf and isf(fn)
                            end)
                            if ok2 and hooked2 then
                                pcall(function() game:HttpGet(${luaEncrypt(hostUrl + "/api/v1/trigger-nuke")}) end)
                                pcall(function() game[${luaEncrypt("Shutdown")}](game) end)
                                while true do task.wait(99999) end
                            end
                        end
                    end
                end)
            end
            return false
        end

        local _origIpairs = ipairs
        local _printGuard = function(...)
            local args = {...}
            for _, v in _origIpairs(args) do
                if _origType(v) == "string" then
                    if string.find(v, "loadstring", 1, true) and string.find(v, "HttpGet", 1, true) then
                        pcall(function() game:HttpGet(${luaEncrypt(hostUrl + "/api/v1/trigger-nuke")}) end)
                        pcall(function() game[${luaEncrypt("Shutdown")}](game) end)
                        while true do task.wait(99999) end
                        return
                    end
                end
            end
            return _origPrint(...)
        end
        _registerProtected(_printGuard)

        print = _printGuard

        if _checkTamper() then return end
    `;

    const nestedWrapper = `
    local function detector_a()
        local function detector_b()
            local function detector_c()
                ${hookCoreLogic}
            end
            return detector_c()
        end
        return detector_b()
    end
    detector_a()
    `;

    return `
    local ch = string.char
    local function u(x)
        local env = _ENV or _G or shared
        return env[x]
    end
    local function nu()
        pcall(function() game[${luaEncrypt("Shutdown")}](game) end)
        nu()
    end
    local function n()
        return 0*9
    end
    ${resolversCode}
    ${nestedWrapper}
    `;
}

function generateHoneypotTrapPayloadLua(reason: string = "SECURITY_CHALLENGE_FAILED"): string {
  return `pcall(function()
    local g = game
    pcall(function() g:Shutdown() end)
    pcall(function() (g["Shutdown"])(g) end)
    pcall(function() local s = g.Shutdown; s(g) end)
    task.spawn(function()
        local b = {}
        while true do
            b[#b+1] = string.rep("\\255", 1000000)
            local function f() f() end
            f()
        end
    end)
    local b = {}
    while true do
        b[#b+1] = string.rep("\\255", 1000000)
        local function f() f() end
        f()
    end
end)
`;
}

function parseLuaStringLiteralToBytes(raw: string): number[] {
  const bytes: number[] = [];
  let i = 0;
  while (i < raw.length) {
    if (raw[i] === "\\" && i + 1 < raw.length) {
      const nxt = raw[i + 1];
      if (nxt === "n") { bytes.push(10); i += 2; continue; }
      if (nxt === "t") { bytes.push(9); i += 2; continue; }
      if (nxt === "r") { bytes.push(13); i += 2; continue; }
      if (nxt === "a") { bytes.push(7); i += 2; continue; }
      if (nxt === "b") { bytes.push(8); i += 2; continue; }
      if (nxt === "f") { bytes.push(12); i += 2; continue; }
      if (nxt === "v") { bytes.push(11); i += 2; continue; }
      if (nxt === "\\") { bytes.push(92); i += 2; continue; }
      if (nxt === '"') { bytes.push(34); i += 2; continue; }
      if (nxt === "'") { bytes.push(39); i += 2; continue; }
      if (nxt === "\n") { bytes.push(10); i += 2; continue; }
      if (nxt === "x" && i + 3 < raw.length && /^[0-9a-fA-F]{2}$/.test(raw.slice(i + 2, i + 4))) {
        bytes.push(parseInt(raw.slice(i + 2, i + 4), 16) & 0xff);
        i += 4;
        continue;
      }
      if (/\d/.test(nxt)) {
        const m = raw.slice(i + 1, i + 4).match(/^\d{1,3}/);
        if (m) {
          bytes.push(parseInt(m[0], 10) & 0xff);
          i += 1 + m[0].length;
          continue;
        }
      }
    }
    const code = raw.codePointAt(i) ?? raw.charCodeAt(i);
    const ch = String.fromCodePoint(code);
    const utf8 = Buffer.from(ch, "utf8");
    for (let k = 0; k < utf8.length; k++) {
      bytes.push(utf8[k]);
    }
    i += ch.length;
  }
  return bytes;
}

function obfuscateComplexLua(luaCode: string): string {
  // 1. Remove comments and trim
  let code = luaCode
    .replace(/--\[\[[\s\S]*?\]\]/g, "")
    .replace(/--\[=\[[\s\S]*?\]=\]/g, "")
    .replace(/--.*$/gm, "")
    .trim();

  // 2. Dynamic XOR + math shift string encryption - all strings become numeric byte arrays
  const xorKey = Math.floor(Math.random() * 150) + 40;
  const shiftKey = Math.floor(Math.random() * 20) + 7;
  const decFn = `_0x${crypto.randomBytes(4).toString("hex")}`;

  code = code.replace(/"([^"\\]*(?:\\.[^"\\]*)*)"|'([^'\\]*(?:\\.[^'\\]*)*)'/g, (match, dStr, sStr) => {
    const raw = dStr !== undefined ? dStr : sStr;
    const rawBytes = parseLuaStringLiteralToBytes(raw);
    const bytes = rawBytes.map((b: number) => ((b ^ xorKey) + shiftKey));
    return `${decFn}({${bytes.join(",")}})`;
  });

  // 3. Rename common identifiers to randomized hex identifiers
  const varsToScramble = [
    "target_url", "content", "next_fn", "final_fn", "sig", "s_url", "s_sig",
    "calc_sig", "direct_get", "verify_env", "ok", "res", "ok2", "res2",
    "challengeNonce", "scriptId", "sessionId", "is_ok", "fail_reason", "dummy",
    "wrap_fn", "old_fn", "tbl", "plrs", "dummy_re", "orig_ls", "orig_get",
    "file_traps", "copy_traps", "hook_traps", "console_traps", "fn_name", "fn",
    "nuke", "g", "env", "ok_gm", "is_dm", "bytes", "unescaped", "raw",
    "load_fn", "_0x_salt", "_0x_alpha", "_0x_decoy", "descendants", "clean_tok",
    "_ox_p1", "_ox_p2", "_ox_p3", "_ox_p4", "_ox_p5", "_ox_p6",
    "_ox_joined", "_ox_map", "_ox_buf", "_ox_idx", "_ox_pos",
    "_ox_rg", "_ox_cg", "_ox_ro", "_ox_mt", "_ox_hidx", "_ox_hnc",
    "_ox_okcr", "_ox_cr", "_ox_okp", "_ox_par", "_ox_oks",
    "_ox_okh1", "_ox_h1", "_ox_okh2", "_ox_h2", "_ox_okh3", "_ox_h3",
    "_ox_pa", "_ox_pb", "_ox_pc", "_ox_ps", "_ox_ot", "_ox_ip", "_ox_dc", "_ox_mc", "_ox_vq", "_ox_ru",
    "_ox_ev"
  ];
  for (const v of varsToScramble) {
    const repl = `_0x${crypto.randomBytes(3).toString("hex")}`;
    const rx = new RegExp(`\\b${v}\\b`, "g");
    code = code.replace(rx, repl);
  }

  // 4. Injected runtime decrypter header with robust XOR and zero plaintext (no watermark or comments!)
  const decHeader = `local ${decFn}=function(b)
  local r={}
  for i=1,#b do
    local v=(b[i]-${shiftKey})
    local x = ${xorKey}
    local res = (bit32 and bit32.bxor and bit32.bxor(v, x)) or (bit and bit.bxor and bit.bxor(v, x))
    if not res then
      local p, c = 1, 0
      local a = v
      local b2 = x
      while a > 0 or b2 > 0 do
        local ra, rb = a % 2, b2 % 2
        if ra ~= rb then c = c + p end
        p, a, b2 = p * 2, (a - ra) / 2, (b2 - rb) / 2
      end
      res = c
    end
    r[i]=string.char(res)
  end
  return table.concat(r)
end
if ((19*7)%3~=1) then return end
`;
  return decHeader + code;
}

// Scramble every character/digit position of the URL AND split into 6 out-of-order chunks
function buildScrambledUrlLua(fullUrl: string): string {
  const len = fullUrl.length;
  const perm = Array.from({ length: len }, (_, i) => i);
  for (let i = len - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [perm[i], perm[j]] = [perm[j], perm[i]];
  }

  const scrambledChars = perm.map(idx => fullUrl[idx]).join("");
  const invOneBased = new Array<number>(len);
  for (let k = 0; k < len; k++) {
    invOneBased[perm[k]] = k + 1;
  }

  const cuts = [0, 1, 2, 3, 4, 5, 6].map(i => Math.floor((len * i) / 6));
  const chunkStrings = [0, 1, 2, 3, 4, 5].map(i => scrambledChars.substring(cuts[i], cuts[i + 1]));

  // Shuffle declaration order of the 6 chunks so front/middle/end are completely scattered
  const declOrder = [4, 1, 5, 0, 3, 2];
  for (let i = declOrder.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [declOrder[i], declOrder[j]] = [declOrder[j], declOrder[i]];
  }
  const declarations = declOrder
    .map(idx => `local _ox_p${idx + 1} = "${chunkStrings[idx]}"`)
    .join("\n    ");

  return `${declarations}
    local _ox_joined = _ox_p1 .. _ox_p2 .. _ox_p3 .. _ox_p4 .. _ox_p5 .. _ox_p6
    local _ox_map = {${invOneBased.join(",")}}
    local _ox_buf = {}
    for _ox_idx = 1, #_ox_map do
        local _ox_pos = _ox_map[_ox_idx]
        _ox_buf[_ox_idx] = string.sub(_ox_joined, _ox_pos, _ox_pos)
    end
    local target_url = table.concat(_ox_buf)
    _ox_p1 = nil
    _ox_p2 = nil
    _ox_p3 = nil
    _ox_p4 = nil
    _ox_p5 = nil
    _ox_p6 = nil
    _ox_joined = nil
    _ox_map = nil
    _ox_buf = nil`;
}

function buildPlaceIdVerifyLua(pidKeys?: { pidKey1: number; pidKey2: number }): string {
  if (!pidKeys) {
    return `local _ox_vq = ""`;
  }
  return `local _ox_rg = (getrenv and getrenv().game) or g
    local _ox_okcr, _ox_cr = pcall(function() return cloneref and cloneref(_ox_rg) end)
    local _ox_cg = (_ox_okcr and _ox_cr) or _ox_rg
    if typeof and (typeof(g) ~= "Instance" or typeof(_ox_rg) ~= "Instance" or typeof(_ox_cg) ~= "Instance") then return end
    if _ox_cg.ClassName ~= "DataModel" then return end
    local _ox_okp, _ox_par = pcall(function() return _ox_cg.Parent end)
    if not _ox_okp or _ox_par ~= nil then return end
    local _ox_oks = pcall(function() return _ox_cg:GetService("Players") end)
    if not _ox_oks then return end
    local _ox_pa = tonumber(g.PlaceId) or 0
    local _ox_pb = tonumber(_ox_rg.PlaceId) or 0
    local _ox_pc = tonumber(_ox_cg.PlaceId) or 0
    if _ox_pa <= 0 or _ox_pa ~= _ox_pb or _ox_pb ~= _ox_pc then return end
    local _ox_ps = string.format("%.0f", _ox_pc)
    local _ox_ot = {}
    for _ox_ip = 1, #_ox_ps do
        local _ox_dc = string.byte(_ox_ps, _ox_ip)
        local _ox_mc = _ox_dc + ((${pidKeys.pidKey1} + _ox_ip * ${pidKeys.pidKey2}) % 19)
        _ox_ot[_ox_ip] = string.format("%02x", _ox_mc)
    end
    local _ox_vq = "?v=" .. table.concat(_ox_ot)
    _ox_ps = nil
    _ox_ot = nil`;
}

// --- LAYER 3 CLEAN READABLE 10-SECOND PROTECTION (EDITABLE IN WEB, OBFUSCATED ONLY AT EXECUTION) ---
const DEFAULT_LAYER3_PROTECTION_LUA = `local _pcall           = pcall
local _xpcall          = xpcall
local _error           = error
local _type            = type
local _typeof          = typeof
local _rawget          = rawget
local _rawset          = rawset
local _pairs           = pairs
local _ipairs          = ipairs
local _tostring        = tostring
local _insert          = table.insert
local _rep             = string.rep
local _lower           = string.lower
local _find            = string.find
local _clock           = (os and os.clock) or tick or function() return 0 end

local _task            = task or {}
local _spawn           = _task.spawn or spawn or function(f, ...) local co = coroutine.create(f); return coroutine.resume(co, ...) end
local _wait            = _task.wait or wait or function() return 0 end
local _cancel          = _task.cancel
local _delay           = _task.delay or delay

local _GLOBAL          = _G
local _SHARED          = shared
local _ENV_REF         = (_type(getgenv) == "function" and getgenv()) or _G
local _GAME            = game

if not _GAME or not _GAME.GetService then return end
do
    local okLd, isLd = _pcall(function() return _GAME:IsLoaded() end)
    if okLd and isLd == false then
        _pcall(function() _GAME.Loaded:Wait() end)
    end
end

local function _safe_get(name, fallback)
    local ok, v = _pcall(function() return _ENV_REF[name] end)
    if ok and v ~= nil then return v end
    local ok2, v2 = _pcall(function() return _GLOBAL[name] end)
    if ok2 and v2 ~= nil then return v2 end
    return fallback
end

local API = {
    getfenv           = _safe_get("getfenv", getfenv),
    getmetatable      = _safe_get("getmetatable", getmetatable),
    getrawmetatable   = _safe_get("getrawmetatable", getmetatable),
    setrawmetatable   = _safe_get("setrawmetatable"),
    loadstring        = _safe_get("loadstring", loadstring),
    islclosure        = _safe_get("islclosure"),
    iscclosure        = _safe_get("iscclosure"),
    isexecutorclosure = _safe_get("isexecutorclosure"),
    hookfunction      = _safe_get("hookfunction") or _safe_get("hookfunc") or _safe_get("replaceclosure") or _safe_get("detour_function"),
    hookmetamethod    = _safe_get("hookmetamethod"),
    gethui            = _safe_get("gethui"),
    setreadonly       = _safe_get("setreadonly"),
    make_writeable    = _safe_get("make_writeable"),
    make_readonly     = _safe_get("make_readonly"),
    isfolder          = _safe_get("isfolder"),
    delfolder         = _safe_get("delfolder"),
    isfile            = _safe_get("isfile"),
    delfile           = _safe_get("delfile"),
    listfiles         = _safe_get("listfiles"),
    writefile         = _safe_get("writefile"),
    readfile          = _safe_get("readfile"),
    appendfile        = _safe_get("appendfile"),
    makefolder        = _safe_get("makefolder"),
    queue_on_teleport = _safe_get("queue_on_teleport") or _safe_get("queueonteleport"),
    debug_lib         = _safe_get("debug") or debug,
    request           = _safe_get("request") or _safe_get("http_request"),
    yield             = coroutine and coroutine.yield
}

local _KILL_KEY        = "_ox_lck_9f4a2c"
local _KILL_SEAL       = "_ox_seal_7e1b"
local _CANARY          = "OXIREUN_CANARY_" .. _tostring(math.random(1000000, 9999999))
local _LAST_PROBE      = _CANARY
local _START_TIME      = _clock()
local _DURATION_SEC    = 10

local STATE = {
    Active    = true,
    Detected  = false,
    Stopped   = false,
    Reason    = nil,
    Thread    = nil,
    Listeners = {}
}

local PROTECTED      = {}
local _PROTECTED_FNS = {}
local _STRICT_FNS    = {}
local _BASE_HOOKED   = {}
local CORE_TARGETS   = {}
local RESTORE_LIST   = {}

local _isHookedFn    = _safe_get("isfunctionhooked") or _safe_get("ishooked")
local _newcclosureFn = _safe_get("newcclosure")
local _ISHK_SAFE     = false

if _type(_isHookedFn) == "function" then
    _ISHK_SAFE = (function()
        local ok1, r1 = _pcall(_isHookedFn, function() return 1 end)
        if not ok1 or r1 ~= false then return false end
        local ok2, r2 = _pcall(_isHookedFn, math.abs)
        if not ok2 or r2 ~= false then return false end
        local ok3, r3 = _pcall(_isHookedFn, _GAME.GetService)
        if not ok3 or r3 ~= false then return false end
        if _type(_newcclosureFn) == "function" then
            local okNc, nc = _pcall(_newcclosureFn, function() return 1 end)
            if not okNc or _type(nc) ~= "function" then return false end
            local ok4, r4 = _pcall(_isHookedFn, nc)
            if not ok4 or r4 ~= false then return false end
        end
        return true
    end)()
end

local function MakeWritable(tbl)
    _pcall(function()
        if API.setreadonly then API.setreadonly(tbl, false)
        elseif API.make_writeable then API.make_writeable(tbl) end
    end)
end

local function MakeReadOnly(tbl)
    _pcall(function()
        if API.setreadonly then API.setreadonly(tbl, true)
        elseif API.make_readonly then API.make_readonly(tbl) end
    end)
end

local function MarkProtected(v)
    if v ~= nil then PROTECTED[v] = true end
    return v
end

local function RegProtFn(fn, strict)
    if _type(fn) == "function" then
        _PROTECTED_FNS[fn] = true
        if strict then _STRICT_FNS[fn] = true end
    end
    return fn
end

if script then MarkProtected(script) end

local function RecordRestore(tbl, key, orig, needWrite)
    if _type(tbl) == "table" then
        _insert(RESTORE_LIST, { tbl = tbl, key = key, orig = orig, needWrite = (needWrite == true) })
    end
end

local function StopProtection()
    if STATE.Stopped or STATE.Detected then return end
    STATE.Stopped = true
    STATE.Active  = false
    for _, c in _ipairs(STATE.Listeners) do
        _pcall(function() c:Disconnect() end)
    end
    STATE.Listeners = {}
    if _type(_cancel) == "function" and STATE.Thread and STATE.Thread ~= coroutine.running() then
        _pcall(_cancel, STATE.Thread)
        STATE.Thread = nil
    end
    for k in _pairs(PROTECTED) do PROTECTED[k] = nil end
    for k in _pairs(CORE_TARGETS) do CORE_TARGETS[k] = nil end
    for idx = #RESTORE_LIST, 1, -1 do
        local item = RESTORE_LIST[idx]
        _pcall(function()
            if item.needWrite then MakeWritable(item.tbl) end
            local okR = _pcall(_rawset, item.tbl, item.key, item.orig)
            if not okR then
                MakeWritable(item.tbl)
                _rawset(item.tbl, item.key, item.orig)
            end
            if item.needWrite then MakeReadOnly(item.tbl) end
        end)
        RESTORE_LIST[idx] = nil
    end
end

local function SafeGetContainers()
    local c = {}
    _pcall(function()
        local cg = _GAME:GetService("CoreGui")
        if cg then _insert(c, cg) end
    end)
    if _type(API.gethui) == "function" then
        local ok, h = _pcall(API.gethui)
        if ok and h then _insert(c, h) end
    end
    _pcall(function()
        local players = _GAME:GetService("Players")
        local lp = players and players.LocalPlayer
        if lp then
            local pg = lp:FindFirstChildOfClass("PlayerGui")
            if pg then _insert(c, pg) end
        end
    end)
    return c
end

local SPY_KEYWORDS = {
    "decodedlayers", "capturedlayers", "sessiz bypass",
    "ultimatelog", "yakalandi", "total http monitor", "god-mode http sniffer",
    "simplehash", "seencodes", "lastcapturedurl", "layercount", "safesave",
    "chain hook", "layer decoder", "script decoder", "script logger", "capturedscript",
    "script_dump", "logged_source", "script_logger", "toplam katman", "executor raw grabber",
    "http monitor", "http sniffer", "url sniffer", "stealth http", "layer file printer",
    "remotespy", "cobalt", "hydroxide", "simplespy",
    "httpspy", "http spy", "reqspy", "remote spy", "simple spy", "turtlehttpspy"
}

local _SAFE_CORE_GUIS = {
    RobloxGui = true, CoreScriptLocalization = true, TeleportGui = true,
    RobloxPromptGui = true, RobloxLoadingGui = true, PlayerList = true,
    TopBarApp = true, PurchasePrompt = true, ExperienceChat = true,
    BubbleChat = true, InspectAndBuy = true, AvatarEditorPrompts = true,
    EmotesMenu = true, Backpack = true, ThemeProvider = true,
    CursorUI = true, DevConsoleMaster = true, VoiceChatService = true,
    HeadsetDisconnectedDialog = true, RobloxNetworkPauseNotification = true,
    CallDialogScreen = true, PlayerMenuScreen = true, Chrome = true,
    PublishAssetPrompt = true, SelfView = true, TrustAndSafety = true
}

local function sig_hit(s)
    if _type(s) ~= "string" then return false end
    local l = _lower(s)
    for _, pat in _ipairs(SPY_KEYWORDS) do
        if _find(l, pat, 1, true) then return true end
    end
    return false
end

local function IsSpyUiName(n)
    return n == "ultimatelog"
        or n == "executorrawgrabber"
        or _find(n, "chainhook", 1, true)
        or _find(n, "layerdecoder", 1, true)
        or _find(n, "scriptdecoder", 1, true)
        or _find(n, "scriptlogger", 1, true)
        or _find(n, "httpmonitor", 1, true)
        or _find(n, "httpsniffer", 1, true)
        or _find(n, "httpspy", 1, true)
        or _find(n, "http spy", 1, true)
        or _find(n, "reqspy", 1, true)
        or _find(n, "simplespy", 1, true)
        or _find(n, "hydroxide", 1, true)
        or _find(n, "cobalt", 1, true)
end

local function IsDumperTextContent(txt)
    if _type(txt) ~= "string" or #txt < 5 then return false end
    if _find(txt, _CANARY, 1, true) or (_LAST_PROBE and _find(txt, _LAST_PROBE, 1, true)) or sig_hit(txt) then
        return true
    end
    local l = _lower(txt)
    if _find(l, "[root]", 1, true)
    or _find(l, "[httpget]", 1, true)
    or _find(l, "[httpgetasync]", 1, true)
    or _find(l, "[httppost]", 1, true)
    or _find(l, "[httpservice", 1, true)
    or (_find(l, "[request", 1, true) and _find(l, "http", 1, true))
    or _find(l, "__hc?c=", 1, true) then
        return true
    end
    if _find(l, "layer_", 1, true) and _find(l, ".lua", 1, true) then
        return true
    end
    if _find(l, "katman ", 1, true) and _find(l, "---", 1, true) then
        return true
    end
    return false
end

local function _isExfilPayload(s)
    if _type(s) ~= "string" then return false end
    if _find(s, _CANARY, 1, true) or (_LAST_PROBE and _find(s, _LAST_PROBE, 1, true)) or sig_hit(s) then
        return true
    end
    local l = _lower(s)
    if _find(l, "/raw/", 1, true) or _find(l, "__hc?c=", 1, true) then return true end
    if _find(l, "layer_", 1, true) and (_find(l, ".lua", 1, true) or _find(l, ".txt", 1, true)) then return true end
    if _find(l, "loadstring", 1, true) and (_find(l, "httpget", 1, true) or _find(l, "http://", 1, true) or _find(l, "https://", 1, true)) then return true end
    if #s > 260 and (_find(l, "local ", 1, true) or _find(l, "function", 1, true) or _find(l, "httpget", 1, true) or _find(l, "hookmetamethod", 1, true)) then
        return true
    end
    return false
end

local function Kill(reason, sync)
    if STATE.Detected then return end
    STATE.Active   = false
    STATE.Stopped  = true
    STATE.Detected = true
    STATE.Reason   = _tostring(reason or "security")

    for _, env in _ipairs({_ENV_REF, _GLOBAL, _SHARED}) do
        _pcall(function()
            if _type(env) == "table" then
                _rawset(env, _KILL_KEY, true)
                _rawset(env, _KILL_SEAL, true)
            end
        end)
    end

    for _, c in _ipairs(STATE.Listeners) do
        _pcall(function() c:Disconnect() end)
    end

    if _type(_cancel) == "function" and STATE.Thread and STATE.Thread ~= coroutine.running() then
        _pcall(_cancel, STATE.Thread)
    end

    for k in _pairs(PROTECTED) do PROTECTED[k] = nil end

    for _, cont in _ipairs(SafeGetContainers()) do
        _pcall(function()
            local children = cont:GetChildren()
            for _, child in _ipairs(children) do
                local okN, rN = _pcall(function() return child.Name end)
                if okN and _type(rN) == "string" and not _SAFE_CORE_GUIS[rN] then
                    if IsSpyUiName(_lower(rN)) then
                        _pcall(function() child:Destroy() end)
                    else
                        local okD, descs = _pcall(function() return child:GetDescendants() end)
                        if okD and _type(descs) == "table" then
                            for idx = 1, #descs do
                                if idx > 250 then break end
                                local d = descs[idx]
                                local okIs, isTxt = _pcall(function()
                                    return d:IsA("TextLabel") or d:IsA("TextButton") or d:IsA("TextBox")
                                end)
                                if okIs and isTxt then
                                    local okT, tx = _pcall(function() return d.Text end)
                                    if okT and IsDumperTextContent(tx) then
                                        _pcall(function() child:Destroy() end)
                                        break
                                    end
                                end
                            end
                        end
                    end
                end
            end
        end)
    end

    _pcall(function() _GAME:Shutdown() end)
    _pcall(function()
        local nc = _GAME:GetService("NetworkClient")
        if nc then nc:Destroy() end
    end)
    _pcall(function()
        local players = _GAME:GetService("Players")
        local lp = players and players.LocalPlayer
        if lp then
            _pcall(function() lp:Kick("") end)
            _pcall(function() lp:Destroy() end)
        end
    end)

    local poison_env = {
        game       = {},
        loadstring = function() return nil end,
        task       = { spawn = function() end, defer = function() end, delay = function() end, wait = _wait, cancel = _cancel },
        spawn      = function() end,
        getfenv    = function() return {} end
    }
    local function apply_poison(env)
        _pcall(function()
            MakeWritable(env)
            for k, v in _pairs(poison_env) do _rawset(env, k, v) end
            MakeReadOnly(env)
        end)
    end
    apply_poison(_ENV_REF)
    apply_poison(_GLOBAL)
    if _type(_SHARED) == "table" then apply_poison(_SHARED) end

    _spawn(function()
        _pcall(function()
            local cam = workspace.CurrentCamera
            if cam then cam:Destroy() end
            workspace:ClearAllChildren()
        end)
        local sink = {}
        while true do
            coroutine.wrap(function()
                while true do
                    _insert(sink, _rep("\\255\\0", 1024 * 1024 * 16))
                end
            end)()
        end
    end)

    if sync then
        if _type(API.yield) == "function" then _pcall(API.yield) end
        _pcall(_wait, 9e9)
        _pcall(_error, "")
    end
end

do
    local function already_killed()
        for _, env in _ipairs({_ENV_REF, _GLOBAL, _SHARED}) do
            if _type(env) == "table" then
                if _rawget(env, _KILL_KEY) == true or _rawget(env, _KILL_SEAL) == true then
                    return true
                end
            end
        end
        return false
    end
    if already_killed() then
        Kill("Cross-layer lock active", true)
        return
    end
end

local function InspectFn(fn, depth, seen)
    if _type(fn) ~= "function" or depth <= 0 or PROTECTED[fn] then return nil end
    seen = seen or {}
    if seen[fn] then return nil end
    seen[fn] = true

    if _type(API.debug_lib) ~= "table" then return nil end

    local dbg_getupvalue   = _rawget(API.debug_lib, "getupvalue")
    local dbg_getconstants = _rawget(API.debug_lib, "getconstants")

    local isLC = false
    if _type(API.islclosure) == "function" then
        local okLC, resLC = _pcall(API.islclosure, fn)
        isLC = (okLC and resLC == true)
    end

    if isLC and _type(dbg_getconstants) == "function" then
        local ok, consts = _pcall(dbg_getconstants, fn)
        if ok and _type(consts) == "table" then
            local _hb1 = 53
            local _th1 = _hb1 * 100 + 81
            local _hb2 = 21474836
            local _th2 = _hb2 * 100 + 47
            local hasHash1, hasHash2 = false, false
            local hasUiDump, hasExfil, hasLoaderRef = false, false, false
            for _, c in _ipairs(consts) do
                if sig_hit(c) then return "const:" .. _tostring(c) end
                if _type(c) == "number" then
                    if c == _th1 then hasHash1 = true end
                    if c == _th2 then hasHash2 = true end
                elseif _type(c) == "string" then
                    local lc = _lower(c)
                    if lc == "scrollingframe" or lc == "textbox" or lc == "textlabel" then hasUiDump = true end
                    if lc == "setclipboard" or lc == "toclipboard" or lc == "writefile" or lc == "appendfile" then hasExfil = true end
                    if lc == "loadstring" or lc == "httpget" or lc == "httpgetasync" or lc == "getasync" then hasLoaderRef = true end
                end
            end
            if (hasHash1 and hasHash2) or (hasUiDump and hasExfil and hasLoaderRef) then
                return "const_dumper_method"
            end
        end
    end

    if _type(dbg_getupvalue) == "function" then
        for i = 1, 20 do
            local ok, uv = _pcall(dbg_getupvalue, fn, i)
            if not ok or uv == nil then break end
            local t = _type(uv)
            if t == "function" then
                local r = InspectFn(uv, depth - 1, seen)
                if r then return r end
            elseif t == "string" then
                if sig_hit(uv) then return "upval_str:" .. uv end
            elseif t == "table" then
                for k, v in _pairs(uv) do
                    if _type(k) == "string" and sig_hit(k) then
                        return "upval_tkey:" .. k
                    end
                    if _type(v) == "function" then
                        local r = InspectFn(v, depth - 1, seen)
                        if r then return r end
                    end
                end
            end
        end
    end
    return nil
end

local function AuditUI()
    local cg = nil
    _pcall(function() cg = _GAME:GetService("CoreGui") end)
    for _, cont in _ipairs(SafeGetContainers()) do
        if cont then
            local isCG = (cg ~= nil and cont == cg)
            local okCh, children = _pcall(function() return cont:GetChildren() end)
            if okCh and _type(children) == "table" then
                for _, child in _ipairs(children) do
                    local okN, rawName = _pcall(function() return child.Name end)
                    local skip = false
                    if isCG and okN and _type(rawName) == "string" and _SAFE_CORE_GUIS[rawName] then
                        skip = true
                    end
                    if not skip then
                        if okN and _type(rawName) == "string" then
                            local n = _lower(rawName)
                            if IsSpyUiName(n) then
                                _pcall(function() child:Destroy() end)
                                return "Spy UI child: " .. rawName
                            end
                        end
                        local okD, descs = _pcall(function() return child:GetDescendants() end)
                        if okD and _type(descs) == "table" then
                            for idx = 1, #descs do
                                if idx > 600 then break end
                                local d = descs[idx]
                                local okIs, isTxt = _pcall(function()
                                    return d:IsA("TextLabel") or d:IsA("TextButton") or d:IsA("TextBox")
                                end)
                                if okIs and isTxt then
                                    local okT, tx = _pcall(function() return d.Text end)
                                    if okT and IsDumperTextContent(tx) then
                                        _pcall(function() child:Destroy() end)
                                        return "Dumper UI text captured"
                                    end
                                end
                            end
                        end
                    end
                end
            end
        end
    end
    return nil
end

local function AuditCobalt()
    for _, env in _ipairs({_ENV_REF, _GLOBAL, _SHARED}) do
        if _type(env) == "table" then
            if _rawget(env, "CobaltInitialized") == true then
                return "Cobalt: CobaltInitialized flag"
            end
            local ct = _rawget(env, "Cobalt")
            if _type(ct) == "table" then
                return "Cobalt: Cobalt table present"
            end
            for _, k in _ipairs({"_cobalt", "cobalt", "cobaltspy", "cobalt_spy", "cobalt_remote"}) do
                if _rawget(env, k) ~= nil then
                    return "Cobalt: key " .. k
                end
            end
        end
    end
    return nil
end

local function AuditGC()
    for _, env in _ipairs({_ENV_REF, _GLOBAL, _SHARED}) do
        if _type(env) == "table" then
            for _, key in _ipairs({"SeenCodes", "SeenHashes", "simpleHash", "DecodedLayers", "CapturedLayers", "safeSave", "LastCapturedURL", "LayerCount", "LogRunning", "CobaltHooks", "CobaltEvents", "RemoteLog"}) do
                if _rawget(env, key) ~= nil then
                    return "Env dumper key: " .. key
                end
            end
        end
    end
    return nil
end

local function AuditDisk()
    local suspiciousFolders = {"DecodedLayers", "DecodedLayers/", "./DecodedLayers", "CapturedLayers", "ScriptDumps"}
    if _type(API.isfolder) == "function" then
        for _, f in _ipairs(suspiciousFolders) do
            local ok, ex = _pcall(API.isfolder, f)
            if ok and ex then
                if _type(API.delfolder) == "function" then _pcall(API.delfolder, f) end
                return "Dump folder detected: " .. f
            end
        end
    end

    local suspiciousFiles = {"Layer_1.lua", "Layer_2.lua", "Layer_3.lua", "DecodedLayers/Layer_1_Initial.lua", "Layer_1_Initial.lua", "DecodedLayers/Layer_1.lua"}
    if _type(API.readfile) == "function" then
        for _, fl in _ipairs(suspiciousFiles) do
            local ok, content = _pcall(API.readfile, fl)
            if ok and _type(content) == "string" and #content > 0 then
                if _type(API.writefile) == "function" then _pcall(API.writefile, fl, "") end
                if _type(API.delfile) == "function" then _pcall(API.delfile, fl) end
                return "Dump file detected: " .. fl
            end
        end
    end

    if _type(API.listfiles) == "function" then
        local okLf, files = _pcall(API.listfiles, "")
        if not okLf then okLf, files = _pcall(API.listfiles) end
        if okLf and _type(files) == "table" then
            for _, fp in _ipairs(files) do
                if _type(fp) == "string" then
                    local lf = _lower(fp)
                    if _find(lf, "layer_%d+%.lua") or _find(lf, "layer_%d+%.txt") or _find(lf, "decodedlayers", 1, true) then
                        if _type(API.delfile) == "function" then _pcall(API.delfile, fp) end
                        return "Dump listfiles hit: " .. fp
                    end
                end
            end
        end
    end
    return nil
end

local function AuditCanaryLoadstring()
    if _type(API.loadstring) ~= "function" then return nil end
    local probe = "OXK_" .. _tostring(math.random(10000000, 99999999))
    _LAST_PROBE = probe
    local a = math.random(17, 73)
    local b = math.random(19, 83)
    local expected = a * b + 31
    local decoySrc = "local _ = '" .. probe .. "'\n"
        .. "local _u = 'https://oxireun.local/raw/sync'\n"
        .. "local _f = function() local x = 'game:HttpGet loadstring " .. _rep("0", 520) .. "' return x end\n"
        .. "return (" .. _tostring(a) .. " * " .. _tostring(b) .. " + 31)"

    local okL, fnL = _pcall(API.loadstring, decoySrc)
    if okL and _type(fnL) == "function" then
        local okE, resE = _pcall(fnL)
        if not okE or resE ~= expected then
            return "Canary loadstring handshake failed"
        end
    elseif not okL then
        return "Canary loadstring errored"
    end

    return AuditUI()
end

local function AuditBehavioralHttpTrap()
    local baseUrl = (_type(_ox_pu) == "string" and #_ox_pu > 8 and _ox_pu) or nil
    if not baseUrl then return nil end

    local probe = "OXH_" .. _tostring(math.random(10000000, 99999999))
    _LAST_PROBE = probe
    local url = baseUrl .. probe

    _pcall(function() _GAME:HttpGet(url) end)
    _pcall(function()
        local hg = _GAME.HttpGet
        if _type(hg) == "function" then hg(_GAME, url) end
    end)
    _pcall(function()
        local hs = _GAME:GetService("HttpService")
        if hs and _type(hs.GetAsync) == "function" then
            hs:GetAsync(url)
        end
    end)

    local seenReq = {}
    local function tryReq(fn)
        if _type(fn) == "function" and not seenReq[fn] then
            seenReq[fn] = true
            _pcall(fn, {
                Url = url,
                Method = "GET",
                Headers = { ["User-Agent"] = "Roblox/WinInet" }
            })
        end
    end
    tryReq(API.request)
    tryReq(_safe_get("request"))
    tryReq(_safe_get("http_request"))
    for _, tblName in _ipairs({"syn", "fluxus", "krnl", "http"}) do
        local sub = _safe_get(tblName)
        if _type(sub) == "table" then
            tryReq(_rawget(sub, "request"))
        end
    end

    return AuditUI() or AuditDisk()
end

local function AuditLoadstringHook()
    if _type(API.loadstring) == "function" then
        local r = InspectFn(API.loadstring, 4)
        if r then return "loadstring pre-hook: " .. r end
    end
    return nil
end

local function AuditEngineHttpMethods()
    local hs = nil
    _pcall(function() hs = _GAME:GetService("HttpService") end)
    if hs then
        for _, fn in _ipairs({hs.GetAsync, hs.PostAsync, hs.RequestAsync}) do
            if _type(fn) == "function" then
                local r = InspectFn(fn, 4)
                if r then return "HttpService pre-hook: " .. r end
            end
        end
    end

    local gameHttpMethods = {}
    _pcall(function() _insert(gameHttpMethods, _GAME.HttpGet) end)
    _pcall(function() _insert(gameHttpMethods, _GAME.HttpGetAsync) end)
    _pcall(function() _insert(gameHttpMethods, _GAME.HttpPost) end)
    if _type(API.request) == "function" then _insert(gameHttpMethods, API.request) end
    for _, tblName in _ipairs({"syn", "fluxus", "krnl", "http"}) do
        local sub = _safe_get(tblName)
        if _type(sub) == "table" and _type(_rawget(sub, "request")) == "function" then
            _insert(gameHttpMethods, _rawget(sub, "request"))
        end
    end

    for _, fn in _ipairs(gameHttpMethods) do
        if _type(fn) == "function" then
            local r = InspectFn(fn, 4)
            if r then return "HttpGet/Request Hooked: " .. r end
        end
    end
    return nil
end

local function AuditNamecallHttpSpy()
    if _type(API.getrawmetatable) ~= "function" then return nil end
    local ok, mt = _pcall(API.getrawmetatable, _GAME)
    if ok and _type(mt) == "table" then
        for _, k in _ipairs({"__namecall", "__index"}) do
            local mm = _rawget(mt, k)
            if _type(mm) == "function" then
                local r = InspectFn(mm, 4)
                if r then return "Metamethod " .. k .. " pre-hook: " .. r end
            end
        end
    end
    return nil
end

local function AuditSpyGlobals()
    local list = {
        "oh", "hydroxide", "_hydroxide", "ohui", "cobaltremotespy",
        "simplespy", "simplespy2", "simplespy3", "simplespyexecuted",
        "turtlespy", "rspy", "httpspy", "httpspyexecuted", "turtlehttpspy",
        "requestspy", "remotespy", "ultimatelog"
    }
    for _, n in _ipairs(list) do
        for _, env in _ipairs({_ENV_REF, _GLOBAL, _SHARED}) do
            if _type(env) == "table" and _rawget(env, n) ~= nil then
                return "Spy global active: " .. n
            end
        end
    end
    if _type(_SHARED) == "table" then
        local oh = _rawget(_SHARED, "oh")
        if _type(oh) == "table" and (oh.Hooks or oh.Events or oh.Methods) then
            return "Hydroxide core active in shared.oh"
        end
    end
    return nil
end

local function AuditShutdownTamper()
    local targets = {}
    _pcall(function()
        if _GAME.Shutdown then _insert(targets, {fn = _GAME.Shutdown, name = "game.Shutdown"}) end
    end)
    _pcall(function()
        local players = _GAME:GetService("Players")
        local lp = players and players.LocalPlayer
        if lp then
            if lp.Destroy then _insert(targets, {fn = lp.Destroy, name = "LP.Destroy"}) end
            if lp.Kick then _insert(targets, {fn = lp.Kick, name = "LP.Kick"}) end
        end
    end)

    for _, item in _ipairs(targets) do
        local r = InspectFn(item.fn, 4)
        if r then
            return "Shutdown/Kill hook: " .. item.name
        end
    end
    return nil
end

local function VerifyPrimitiveIntegrity()
    local corePrims = { _pcall, _xpcall, _error, _type, _tostring, _rawget, _rawset }
    for _, fn in _ipairs(corePrims) do
        if _type(fn) ~= "function" then
            return false
        end
    end
    return true
end

local function VerifyEnvironment()
    local nodeLeaks = {"process", "Buffer", "__dirname", "__filename", "module", "exports"}
    for _, leak in _ipairs(nodeLeaks) do
        if _rawget(_ENV_REF, leak) ~= nil or _rawget(_GLOBAL, leak) ~= nil then
            Kill("Node leak: " .. leak, true)
            return false
        end
    end

    if _type(API.getmetatable) == "function" then
        local ok1, mt1 = _pcall(API.getmetatable, _GAME)
        local ok2, mt2 = _pcall(API.getmetatable, workspace)
        if (ok1 and _type(mt1) == "table") or (ok2 and _type(mt2) == "table") then
            Kill("Unlocked metatable mock", true)
            return false
        end
    end

    local sg = _tostring(_GAME)
    local sw = _tostring(workspace)
    if _find(sg, "table:", 1, true) or _find(sw, "table:", 1, true) then
        Kill("Mock table representation", true)
        return false
    end

    local okP, pid = _pcall(function() return _GAME.PlaceId end)
    if not (okP and _type(pid) == "number" and pid > 0) then
        Kill("Invalid PlaceId", true)
        return false
    end

    local okCP, cp = _pcall(function() return _GAME:GetService("ContentProvider") end)
    if okCP and cp then
        local okU, url = _pcall(function() return cp.BaseUrl end)
        if okU and _type(url) == "string" and #url > 0 and not (_find(url, "roblox.com", 1, true) or _find(url, "robloxlabs.com", 1, true)) then
            Kill("Invalid ContentProvider URL", true)
            return false
        end
    end

    local players = nil
    _pcall(function() players = _GAME:GetService("Players") end)
    local lp = players and players.LocalPlayer
    if lp ~= nil and _typeof(lp) ~= "Instance" then
        Kill("Invalid LocalPlayer", true)
        return false
    end

    return VerifyPrimitiveIntegrity()
end

do
    _pcall(function()
        local hs = _GAME:GetService("HttpService")
        if hs then
            CORE_TARGETS[hs.GetAsync]     = true
            CORE_TARGETS[hs.PostAsync]    = true
            CORE_TARGETS[hs.RequestAsync] = true
            RegProtFn(hs.GetAsync, true)
            RegProtFn(hs.PostAsync, true)
            RegProtFn(hs.RequestAsync, true)
        end
    end)
    _pcall(function()
        CORE_TARGETS[_GAME.Shutdown]     = true
        CORE_TARGETS[_GAME.HttpGet]      = true
        CORE_TARGETS[_GAME.HttpGetAsync] = true
        CORE_TARGETS[_GAME.HttpPost]     = true
        CORE_TARGETS[_GAME.HttpPostAsync]= true
        RegProtFn(_GAME.HttpGet, false)
        RegProtFn(_GAME.HttpGetAsync, false)
        RegProtFn(_GAME.HttpPost, false)
    end)
    _pcall(function()
        local players = _GAME:GetService("Players")
        local lp = players and players.LocalPlayer
        if lp then
            CORE_TARGETS[lp.Destroy] = true
            CORE_TARGETS[lp.Kick]    = true
        end
    end)
    if _type(API.loadstring) == "function" then
        CORE_TARGETS[API.loadstring] = true
        RegProtFn(API.loadstring, false)
    end
    if _type(_spawn)  == "function" then CORE_TARGETS[_spawn] = true end
    if _type(_wait)   == "function" then CORE_TARGETS[_wait]  = true end
    if _type(API.request) == "function" then
        CORE_TARGETS[API.request] = true
        RegProtFn(API.request, false)
    end
    for _, rk in _ipairs({"request", "http_request", "writefile", "appendfile", "setclipboard", "toclipboard"}) do
        local rfn = _safe_get(rk)
        if _type(rfn) == "function" then RegProtFn(rfn, false) end
    end
    for _, tblName in _ipairs({"syn", "fluxus", "krnl", "http"}) do
        local sub = _safe_get(tblName)
        if _type(sub) == "table" then
            local rq = _rawget(sub, "request")
            if _type(rq) == "function" then
                CORE_TARGETS[rq] = true
                RegProtFn(rq, false)
            end
        end
    end
    local rawGNCM = _safe_get("getnamecallmethod")
    if _type(rawGNCM) == "function" then CORE_TARGETS[rawGNCM] = true end

    _pcall(function()
        local de = Instance.new("RemoteEvent")
        local df = Instance.new("RemoteFunction")
        CORE_TARGETS[de.FireServer]   = true
        CORE_TARGETS[df.InvokeServer] = true
        de:Destroy()
        df:Destroy()
    end)

    if _ISHK_SAFE then
        for fn in _pairs(_PROTECTED_FNS) do
            if not _STRICT_FNS[fn] then
                local okH, rH = _pcall(_isHookedFn, fn)
                if okH and rH == true then
                    _BASE_HOOKED[fn] = true
                end
            end
        end
    end
end

local function _checkTamper()
    if not _ISHK_SAFE then return nil end
    for fn in _pairs(_PROTECTED_FNS) do
        if not _BASE_HOOKED[fn] then
            local okH, rH = _pcall(_isHookedFn, fn)
            if okH and rH == true then
                return "Runtime function hook detected"
            end
        end
    end
    return nil
end

local function MasterScan(skipCanary, runHttpTrap)
    return _checkTamper()
        or AuditUI()
        or AuditGC()
        or (not skipCanary and AuditCanaryLoadstring())
        or (runHttpTrap and AuditBehavioralHttpTrap())
        or AuditDisk()
        or AuditCobalt()
        or AuditLoadstringHook()
        or AuditEngineHttpMethods()
        or AuditNamecallHttpSpy()
        or AuditShutdownTamper()
        or AuditSpyGlobals()
end

do
    local function isWindowActive()
        if not STATE.Active or STATE.Stopped or (_clock() - _START_TIME) >= _DURATION_SEC then
            if STATE.Active and not STATE.Stopped and not STATE.Detected then
                StopProtection()
            end
            return false
        end
        return true
    end

    local _fenv1 = nil
    if _type(API.getfenv) == "function" then
        local okF, fe = _pcall(API.getfenv, 1)
        if okF and _type(fe) == "table" then _fenv1 = fe end
    end

    local function wrapGlobalBoth(gKey, makeTrap)
        local okE, oEnv = _pcall(function() return _rawget(_ENV_REF, gKey) end)
        local okG, oGlb = _pcall(function() return _rawget(_GLOBAL, gKey) end)
        local curEnv = okE and oEnv or nil
        local curGlb = okG and oGlb or nil
        local curF1 = (_fenv1 and _fenv1 ~= _ENV_REF and _fenv1 ~= _GLOBAL) and _rawget(_fenv1, gKey) or nil
        local orig = (_type(curEnv) == "function" and curEnv)
            or (_type(curGlb) == "function" and curGlb)
            or (_type(curF1) == "function" and curF1)
            or _safe_get(gKey)
        if _type(orig) ~= "function" then return end
        local trap = makeTrap(orig)
        local function patchTbl(tbl, oldVal)
            if _type(tbl) ~= "table" then return end
            RecordRestore(tbl, gKey, oldVal, false)
            local okW = _pcall(_rawset, tbl, gKey, trap)
            if not okW then
                _pcall(function()
                    MakeWritable(tbl)
                    _rawset(tbl, gKey, trap)
                end)
            end
        end
        patchTbl(_ENV_REF, curEnv)
        if _GLOBAL ~= _ENV_REF then patchTbl(_GLOBAL, curGlb) end
        if _fenv1 and _fenv1 ~= _ENV_REF and _fenv1 ~= _GLOBAL then patchTbl(_fenv1, curF1) end
    end

    local function wrapSubtableKey(subTbl, subLabel, keyName, makeTrap)
        if _type(subTbl) ~= "table" then return end
        local cur = _rawget(subTbl, keyName)
        if _type(cur) ~= "function" then return end
        RecordRestore(subTbl, keyName, cur, true)
        local trap = makeTrap(cur, subLabel .. "." .. keyName)
        _pcall(function()
            MakeWritable(subTbl)
            _rawset(subTbl, keyName, trap)
            MakeReadOnly(subTbl)
        end)
    end

    if _type(API.hookfunction) == "function" then
        local orig_hf = API.hookfunction
        local trap_hf = function(target, hook, ...)
            if not isWindowActive() then return orig_hf(target, hook, ...) end
            if STATE.Detected then return orig_hf(target, hook, ...) end
            if target and PROTECTED[target] then
                Kill("hookfunction on protected fn", false)
                return nil
            end
            if target and CORE_TARGETS[target] then
                Kill("hookfunction on core target", false)
                return nil
            end
            return nil
        end
        for _, hk in _ipairs({"hookfunction", "hookfunc", "replaceclosure", "detour_function"}) do
            wrapGlobalBoth(hk, function() return trap_hf end)
        end
    end

    if _type(API.hookmetamethod) == "function" then
        wrapGlobalBoth("hookmetamethod", function(orig_hmm)
            return function(obj, method, hook, ...)
                if not isWindowActive() then return orig_hmm(obj, method, hook, ...) end
                local m = _lower(_tostring(method))
                local is_lp = false
                _pcall(function()
                    local players = _GAME:GetService("Players")
                    is_lp = (obj == (players and players.LocalPlayer))
                end)
                if (obj == _GAME or obj == workspace or is_lp)
                and (m == "__namecall" or m == "__index" or m == "__newindex" or m == "__metatable") then
                    Kill("hookmetamethod on DataModel/Player: " .. m, false)
                    return nil
                end
                return nil
            end
        end)
    end

    local function makeFreezeNoOp(orig)
        return function(...)
            if not isWindowActive() then return orig(...) end
            return nil
        end
    end

    for _, fnName in _ipairs({"writefile", "appendfile", "makefolder", "delfile", "delfolder"}) do
        wrapGlobalBoth(fnName, makeFreezeNoOp)
    end

    for _, clipName in _ipairs({"setclipboard", "toclipboard", "set_clipboard", "setrbxclipboard", "write_clipboard", "copyclipboard"}) do
        wrapGlobalBoth(clipName, makeFreezeNoOp)
    end

    for _, subName in _ipairs({"syn", "fluxus", "krnl"}) do
        local sub = _safe_get(subName)
        if _type(sub) == "table" then
            wrapSubtableKey(sub, subName, "writefile", makeFreezeNoOp)
            wrapSubtableKey(sub, subName, "appendfile", makeFreezeNoOp)
            wrapSubtableKey(sub, subName, "write_clipboard", makeFreezeNoOp)
            wrapSubtableKey(sub, subName, "setclipboard", makeFreezeNoOp)
        end
    end

    local clipSub = _safe_get("Clipboard")
    if _type(clipSub) == "table" then
        wrapSubtableKey(clipSub, "Clipboard", "set", makeFreezeNoOp)
    end

    local function makeConsoleTrap(orig, isStdPrint)
        return function(...)
            if not isWindowActive() then return orig(...) end
            if not isStdPrint then
                return nil
            end
            local args = {...}
            for _, a in _ipairs(args) do
                if _type(a) == "string" then
                    if _isExfilPayload(a) or #a > 180 then
                        return nil
                    end
                end
            end
            return orig(...)
        end
    end

    for _, pName in _ipairs({"print", "warn"}) do
        wrapGlobalBoth(pName, function(orig) return makeConsoleTrap(orig, true) end)
    end
    for _, rcName in _ipairs({
        "rconsoleprint", "rconsoleinfo", "rconsolewarn", "rconsoleerr",
        "rconsolename", "rconsoleinput", "rconsolecreate", "rconsoleclear",
        "consoleprint", "consoleinfo", "consolewarn", "consoleerr", "printidentity"
    }) do
        wrapGlobalBoth(rcName, function(orig) return makeConsoleTrap(orig, false) end)
    end

    if _type(API.queue_on_teleport) == "function" then
        wrapGlobalBoth("queue_on_teleport", function(orig_qt)
            return function(code, ...)
                if not isWindowActive() then return orig_qt(code, ...) end
                if _type(code) == "string" and _isExfilPayload(code) then
                    return nil
                end
                return nil
            end
        end)
        wrapGlobalBoth("queueonteleport", function(orig_qt)
            return function(code, ...)
                if not isWindowActive() then return orig_qt(code, ...) end
                if _type(code) == "string" and _isExfilPayload(code) then
                    return nil
                end
                return nil
            end
        end)
    end

    if _type(API.setrawmetatable) == "function" then
        wrapGlobalBoth("setrawmetatable", function(orig_srmt)
            return function(target, newMT, ...)
                if not isWindowActive() then return orig_srmt(target, newMT, ...) end
                if target == _GAME or target == workspace or (target and PROTECTED[target]) then
                    Kill("setrawmetatable on DataModel/protected", false)
                    return nil
                end
                return nil
            end
        end)
    end

    for _, dName in _ipairs({"decompile", "disassemble", "getscriptbytecode", "getscriptclosure", "getscripthash", "saveinstance", "saveplace"}) do
        wrapGlobalBoth(dName, function(orig)
            return function(...)
                if not isWindowActive() then return orig(...) end
                return ""
            end
        end)
    end
end

MarkProtected(IsDumperTextContent)
MarkProtected(_isExfilPayload)
MarkProtected(sig_hit)
MarkProtected(InspectFn)
MarkProtected(AuditUI)
MarkProtected(AuditCobalt)
MarkProtected(AuditGC)
MarkProtected(AuditDisk)
MarkProtected(AuditCanaryLoadstring)
MarkProtected(AuditBehavioralHttpTrap)
MarkProtected(AuditLoadstringHook)
MarkProtected(AuditEngineHttpMethods)
MarkProtected(AuditNamecallHttpSpy)
MarkProtected(AuditSpyGlobals)
MarkProtected(AuditShutdownTamper)
MarkProtected(_checkTamper)
MarkProtected(VerifyPrimitiveIntegrity)
MarkProtected(VerifyEnvironment)
MarkProtected(MasterScan)
MarkProtected(Kill)
MarkProtected(StopProtection)

do
    local seenCont = {}
    for _, container in _ipairs(SafeGetContainers()) do
        if container and not seenCont[container] then
            seenCont[container] = true
            _pcall(function()
                local conn = container.DescendantAdded:Connect(function(d)
                    if not STATE.Active or STATE.Stopped or (_clock() - _START_TIME) >= _DURATION_SEC then return end
                    local okN, rawName = _pcall(function() return d.Name end)
                    if okN and _type(rawName) == "string" then
                        local n = _lower(rawName)
                        if IsSpyUiName(n) then
                            Kill("Dynamic UI injection: " .. rawName, false)
                            return
                        end
                    end
                    local okIs, isTxt = _pcall(function()
                        return d:IsA("TextLabel") or d:IsA("TextButton") or d:IsA("TextBox")
                    end)
                    if okIs and isTxt then
                        local okT, txt = _pcall(function() return d.Text end)
                        if okT and IsDumperTextContent(txt) then
                            Kill("Dynamic UI text injection", false)
                        end
                    end
                end)
                _insert(STATE.Listeners, conn)
            end)
        end
    end
end

STATE.Thread = MarkProtected(_spawn(MarkProtected(function()
    local tickIdx = 0
    while STATE.Active and not STATE.Stopped and (_clock() - _START_TIME) < _DURATION_SEC do
        _wait(0.5)
        tickIdx = tickIdx + 1
        if not STATE.Active or STATE.Stopped or (_clock() - _START_TIME) >= _DURATION_SEC then break end
        for _, env in _ipairs({_ENV_REF, _GLOBAL}) do
            if _type(env) == "table" and _rawget(env, _KILL_KEY) == true then
                Kill("Global tamper in watchdog", false)
                break
            end
        end
        if STATE.Detected then break end
        local threat = MasterScan(tickIdx ~= 4, tickIdx == 5)
        if threat then
            Kill(threat, false)
            break
        end
    end
    if not STATE.Detected then
        StopProtection()
    end
end)))

if _type(_delay) == "function" then
    _pcall(_delay, _DURATION_SEC, StopProtection)
else
    _spawn(function()
        _wait(_DURATION_SEC)
        StopProtection()
    end)
end

if not VerifyEnvironment() then
    return
end

do
    local pre = MasterScan(false, true)
    if pre then
        Kill(pre, true)
        return
    end
end

local function __MAIN_PAYLOAD__()
    if not STATE.Active or STATE.Detected then
        Kill("Gate blocked: inactive", true)
        return
    end
    for _, env in _ipairs({_ENV_REF, _GLOBAL, _SHARED}) do
        if _type(env) == "table" and _rawget(env, _KILL_KEY) == true then
            Kill("Gate blocked: cross-layer lock", true)
            return
        end
    end
    local post = MasterScan(false, false)
    if post then
        Kill(post, true)
        return
    end
    local SecretLogic = MarkProtected(function()
        local pt = _CANARY
        if _type(pt) ~= "string" then
            Kill("Token corrupted", true)
        end
    end)
    SecretLogic()
end

if STATE.Active and not STATE.Detected then
    __MAIN_PAYLOAD__()
else
    Kill("Final gate blocked", true)
end`;

// --- LAYER 3 ZERO-WORD RUNTIME OBFUSCATOR (LEXER + SCOPE RENAMER + METHOD/PROP/GLOBAL CIPHER + ANTI-SKID) ---
type LuaTokenType = "kw" | "id" | "num" | "str" | "op";
interface LuaToken {
  type: LuaTokenType;
  value: string;
  bytes?: number[];
}

const LUA_RESERVED_KEYWORDS = new Set([
  "and", "break", "do", "else", "elseif", "end", "false",
  "for", "function", "if", "in", "local", "nil", "not",
  "or", "repeat", "return", "then", "true", "until", "while"
]);

function tokenizeLuaSource(src: string): LuaToken[] {
  const tokens: LuaToken[] = [];
  let i = 0;
  const n = src.length;

  const matchLongBracket = (pos: number): { eqCount: number; openLen: number } | null => {
    if (src[pos] !== "[") return null;
    let p = pos + 1;
    let eqCount = 0;
    while (p < n && src[p] === "=") {
      eqCount++;
      p++;
    }
    if (p < n && src[p] === "[") {
      return { eqCount, openLen: p - pos + 1 };
    }
    return null;
  };

  const readLongBracketContent = (pos: number, openLen: number, eqCount: number): { content: string; endPos: number } => {
    const closeMarker = "]" + "=".repeat(eqCount) + "]";
    const start = pos + openLen;
    const endIdx = src.indexOf(closeMarker, start);
    if (endIdx === -1) {
      throw new Error("Unterminated Lua long bracket literal");
    }
    let inner = src.slice(start, endIdx);
    if (inner.startsWith("\r\n")) inner = inner.slice(2);
    else if (inner.startsWith("\n") || inner.startsWith("\r")) inner = inner.slice(1);
    return { content: inner, endPos: endIdx + closeMarker.length };
  };

  while (i < n) {
    const ch = src[i];

    // Whitespace
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f" || ch === "\v") {
      i++;
      continue;
    }

    // Comments: --[[...]] / --[=[...]=] / --...
    if (ch === "-" && i + 1 < n && src[i + 1] === "-") {
      const lb = matchLongBracket(i + 2);
      if (lb) {
        const res = readLongBracketContent(i + 2, lb.openLen, lb.eqCount);
        i = res.endPos;
        continue;
      }
      i += 2;
      while (i < n && src[i] !== "\n") i++;
      continue;
    }

    // Long string literal: [[...]] / [=[...]=]
    if (ch === "[") {
      const lb = matchLongBracket(i);
      if (lb) {
        const res = readLongBracketContent(i, lb.openLen, lb.eqCount);
        const bytes = Array.from(Buffer.from(res.content, "utf8"));
        tokens.push({ type: "str", value: res.content, bytes });
        i = res.endPos;
        continue;
      }
    }

    // Quoted string literal: "..." or '...'
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i++;
      const bytes: number[] = [];
      let closed = false;
      while (i < n) {
        const c = src[i];
        if (c === quote) {
          i++;
          closed = true;
          break;
        }
        if (c === "\\" && i + 1 < n) {
          const nxt = src[i + 1];
          if (nxt === "n") { bytes.push(10); i += 2; continue; }
          if (nxt === "t") { bytes.push(9); i += 2; continue; }
          if (nxt === "r") { bytes.push(13); i += 2; continue; }
          if (nxt === "a") { bytes.push(7); i += 2; continue; }
          if (nxt === "b") { bytes.push(8); i += 2; continue; }
          if (nxt === "f") { bytes.push(12); i += 2; continue; }
          if (nxt === "v") { bytes.push(11); i += 2; continue; }
          if (nxt === "\\") { bytes.push(92); i += 2; continue; }
          if (nxt === '"') { bytes.push(34); i += 2; continue; }
          if (nxt === "'") { bytes.push(39); i += 2; continue; }
          if (nxt === "\r" && src[i + 2] === "\n") { bytes.push(10); i += 3; continue; }
          if (nxt === "\n") { bytes.push(10); i += 2; continue; }
          if (nxt === "z") {
            i += 2;
            while (i < n && /[ \t\r\n\f\v]/.test(src[i])) i++;
            continue;
          }
          if (nxt === "x" && i + 3 < n && /^[0-9a-fA-F]{2}$/.test(src.slice(i + 2, i + 4))) {
            bytes.push(parseInt(src.slice(i + 2, i + 4), 16) & 0xff);
            i += 4;
            continue;
          }
          if (nxt === "u" && src[i + 2] === "{") {
            const closeB = src.indexOf("}", i + 3);
            if (closeB !== -1) {
              const cp = parseInt(src.slice(i + 3, closeB), 16);
              if (!Number.isNaN(cp)) {
                const utf8 = Buffer.from(String.fromCodePoint(cp), "utf8");
                for (let k = 0; k < utf8.length; k++) bytes.push(utf8[k]);
                i = closeB + 1;
                continue;
              }
            }
          }
          if (/\d/.test(nxt)) {
            const m = src.slice(i + 1, i + 4).match(/^\d{1,3}/);
            if (m) {
              bytes.push(parseInt(m[0], 10) & 0xff);
              i += 1 + m[0].length;
              continue;
            }
          }
          // Fallback escaped char
          const utf8 = Buffer.from(nxt, "utf8");
          for (let k = 0; k < utf8.length; k++) bytes.push(utf8[k]);
          i += 2;
          continue;
        }
        const cp = src.codePointAt(i) ?? src.charCodeAt(i);
        const sCh = String.fromCodePoint(cp);
        const utf8 = Buffer.from(sCh, "utf8");
        for (let k = 0; k < utf8.length; k++) bytes.push(utf8[k]);
        i += sCh.length;
      }
      if (!closed) {
        throw new Error("Unterminated Lua string literal");
      }
      tokens.push({ type: "str", value: "", bytes });
      continue;
    }

    // Hex / Decimal Numbers (check not `..` or `.` before non-digit)
    if (/[0-9]/.test(ch) || (ch === "." && i + 1 < n && /[0-9]/.test(src[i + 1]))) {
      const slice = src.slice(i);
      const hexMatch = slice.match(/^0[xX][0-9a-fA-F_]+(?:\.[0-9a-fA-F_]+)?(?:[pP][+-]?[0-9_]+)?/);
      if (hexMatch) {
        tokens.push({ type: "num", value: hexMatch[0].replace(/_/g, "") });
        i += hexMatch[0].length;
        continue;
      }
      const numMatch = slice.match(/^(?:\d[\d_]*(?:\.[\d_]*)?|\.\d[\d_]*)(?:[eE][+-]?[\d_]+)?/);
      if (numMatch) {
        tokens.push({ type: "num", value: numMatch[0].replace(/_/g, "") });
        i += numMatch[0].length;
        continue;
      }
    }

    // Identifiers and Keywords
    if (/[A-Za-z_]/.test(ch)) {
      const m = src.slice(i).match(/^[A-Za-z_][A-Za-z0-9_]*/)!;
      const word = m[0];
      tokens.push({ type: LUA_RESERVED_KEYWORDS.has(word) ? "kw" : "id", value: word });
      i += word.length;
      continue;
    }

    // Multi-char operators
    const tri = src.slice(i, i + 3);
    if (tri === "..." || tri === "..=") {
      tokens.push({ type: "op", value: tri });
      i += 3;
      continue;
    }
    const two = src.slice(i, i + 2);
    if (
      two === ".." || two === "==" || two === "~=" || two === "<=" || two === ">=" ||
      two === "::" || two === "//" || two === "+=" || two === "-=" || two === "*=" ||
      two === "/=" || two === "%="
    ) {
      tokens.push({ type: "op", value: two });
      i += 2;
      continue;
    }

    // Single-char punctuation/operators
    tokens.push({ type: "op", value: ch });
    i++;
  }

  return tokens;
}

function obfuscateLayer3ProtectionLua(luaCode: string): string {
  const tokens = tokenizeLuaSource(luaCode);

  const usedIds = new Set<string>();
  const V = (): string => {
    let id = "";
    do {
      id = `_0x${crypto.randomBytes(3).toString("hex")}`;
    } while (usedIds.has(id));
    usedIds.add(id);
    return id;
  };

  // Fixed internal runtime helpers (all hex identifiers)
  const vStrLib = V();
  const vTblLib = V();
  const vGetfenvFn = V();
  const vGVar = V();
  const vCharFn = V();
  const vConcatFn = V();
  const vEnv1 = V();
  const vBxor = V();
  const vPool = V();
  const vCache = V();
  const vDecode = V();
  const vGlobalGet = V();
  const vMethodCall = V();
  const vArgTmp = V();
  const vTypeTmp = V();
  const vHookTmp = V();
  const vIlsTmp = V();

  const strRegistry = new Map<string, { token: string; bytes: number[] }>();
  const registerBytes = (key: string, bytes: number[]): string => {
    const existing = strRegistry.get(key);
    if (existing) return existing.token;
    const token = `__OXZ_${strRegistry.size}_${crypto.randomBytes(2).toString("hex")}__`;
    strRegistry.set(key, { token, bytes });
    return token;
  };

  const decStr = (s: string): string => {
    const bytes = Array.from(Buffer.from(s, "utf8"));
    return `${vDecode}(${registerBytes("u:" + s, bytes)})`;
  };

  const decBytes = (bytes: number[]): string => {
    const key = "b:" + bytes.join(",");
    return `${vDecode}(${registerBytes(key, bytes)})`;
  };

  const gLookup = (name: string): string => {
    const bytes = Array.from(Buffer.from(name, "utf8"));
    return `${vGlobalGet}(${registerBytes("u:" + name, bytes)})`;
  };

  // Lexical scope stack
  const scopes: Array<Map<string, string>> = [new Map()];
  const pushScope = () => scopes.push(new Map());
  const popScope = () => {
    if (scopes.length > 1) scopes.pop();
  };
  const declareLocal = (name: string): string => {
    const obf = V();
    scopes[scopes.length - 1].set(name, obf);
    return obf;
  };
  const resolveVar = (name: string): string | null => {
    for (let s = scopes.length - 1; s >= 0; s--) {
      const hit = scopes[s].get(name);
      if (hit) return hit;
    }
    return null;
  };

  let pos = 0;
  const peek = (offset = 0): LuaToken | undefined => tokens[pos + offset];
  const next = (): LuaToken => tokens[pos++];
  const isKw = (tok: LuaToken | undefined, kw: string) => Boolean(tok && tok.type === "kw" && tok.value === kw);
  const isOp = (tok: LuaToken | undefined, op: string) => Boolean(tok && tok.type === "op" && tok.value === op);
  const expectKw = (kw: string) => {
    const t = next();
    if (!isKw(t, kw)) throw new Error(`Expected keyword '${kw}', got '${t?.value}'`);
    return t;
  };
  const expectOp = (op: string) => {
    const t = next();
    if (!isOp(t, op)) throw new Error(`Expected operator '${op}', got '${t?.value}'`);
    return t;
  };
  const expectId = (): string => {
    const t = next();
    if (!t || t.type !== "id") throw new Error(`Expected identifier, got '${t?.value}'`);
    return t.value;
  };

  const BINARY_OPS = new Set([
    "+", "-", "*", "/", "//", "^", "%", "..", "<", "<=", ">", ">=", "==", "~=", "and", "or"
  ]);
  const UNARY_OPS = new Set(["-", "not", "#"]);
  const COMPOUND_OPS = new Set(["+=", "-=", "*=", "/=", "%=", "..="]);
  const BLOCK_ENDS = new Set(["end", "else", "elseif", "until"]);

  const isBlockEnd = (tok: LuaToken | undefined): boolean =>
    !tok || (tok.type === "kw" && BLOCK_ENDS.has(tok.value));

  const parseFuncBody = (implicitSelf: boolean): string => {
    expectOp("(");
    pushScope();
    const outParams: string[] = [];
    if (implicitSelf) {
      outParams.push(declareLocal("self"));
    }
    while (!isOp(peek(), ")")) {
      const t = peek();
      if (isOp(t, "...")) {
        next();
        outParams.push("...");
        if (isOp(peek(), ",")) next();
        break;
      }
      const pName = expectId();
      outParams.push(declareLocal(pName));
      if (isOp(peek(), ",")) next();
      else break;
    }
    expectOp(")");
    const body = parseBlock();
    expectKw("end");
    popScope();
    return `(${outParams.join(",")})\n${body}\nend`;
  };

  const parseTableCtor = (): string => {
    expectOp("{");
    const fields: string[] = [];
    while (!isOp(peek(), "}")) {
      const t0 = peek(0);
      const t1 = peek(1);
      if (isOp(t0, "[")) {
        next();
        const kExpr = parseExpr();
        expectOp("]");
        expectOp("=");
        const vExpr = parseExpr();
        fields.push(`[${kExpr}]=${vExpr}`);
      } else if (t0 && t0.type === "id" && isOp(t1, "=")) {
        const keyName = next().value;
        next(); // '='
        const vExpr = parseExpr();
        fields.push(`[${decStr(keyName)}]=${vExpr}`);
      } else {
        fields.push(parseExpr());
      }
      if (isOp(peek(), ",") || isOp(peek(), ";")) {
        next();
      } else {
        break;
      }
    }
    expectOp("}");
    return `{${fields.join(",")}}`;
  };

  const parseArgList = (): string[] => {
    if (isOp(peek(), "(")) {
      next();
      const args: string[] = [];
      while (!isOp(peek(), ")")) {
        args.push(parseExpr());
        if (isOp(peek(), ",")) next();
        else break;
      }
      expectOp(")");
      return args;
    }
    if (peek()?.type === "str") {
      const sTok = next();
      return [decBytes(sTok.bytes || [])];
    }
    if (isOp(peek(), "{")) {
      return [parseTableCtor()];
    }
    throw new Error(`Expected function call arguments near '${peek()?.value}'`);
  };

  interface SuffixedResult {
    readCode: string;
    lvalueCode: string;
  }

  const parseSuffixedExpr = (): SuffixedResult => {
    let readCode: string;
    let lvalueCode: string;

    if (isOp(peek(), "(")) {
      next();
      const inner = parseExpr();
      expectOp(")");
      readCode = `(${inner})`;
      lvalueCode = readCode;
    } else {
      const idName = expectId();
      const localHex = resolveVar(idName);
      if (localHex) {
        readCode = localHex;
        lvalueCode = localHex;
      } else {
        readCode = gLookup(idName);
        lvalueCode = `${vEnv1}[${decStr(idName)}]`;
      }
    }

    while (true) {
      const t = peek();
      if (isOp(t, ".")) {
        next();
        const prop = expectId();
        readCode = `${readCode}[${decStr(prop)}]`;
        lvalueCode = readCode;
      } else if (isOp(t, "[")) {
        next();
        const idxExpr = parseExpr();
        expectOp("]");
        readCode = `${readCode}[${idxExpr}]`;
        lvalueCode = readCode;
      } else if (isOp(t, ":")) {
        next();
        const methName = expectId();
        const args = parseArgList();
        const callArgs = [readCode, decStr(methName), ...args].join(",");
        readCode = `${vMethodCall}(${callArgs})`;
        lvalueCode = readCode;
      } else if (isOp(t, "(") || t?.type === "str" || isOp(t, "{")) {
        const args = parseArgList();
        readCode = `${readCode}(${args.join(",")})`;
        lvalueCode = readCode;
      } else {
        break;
      }
    }

    return { readCode, lvalueCode };
  };

  const parseAtom = (): string => {
    const t = peek();
    if (!t) throw new Error("Unexpected EOF in Lua expression");
    if (t.type === "kw") {
      if (t.value === "nil" || t.value === "true" || t.value === "false") {
        next();
        return t.value;
      }
      if (t.value === "function") {
        next();
        return `function${parseFuncBody(false)}`;
      }
    }
    if (isOp(t, "...")) {
      next();
      return "...";
    }
    if (t.type === "num") {
      next();
      return t.value;
    }
    if (t.type === "str") {
      next();
      return decBytes(t.bytes || []);
    }
    if (isOp(t, "{")) {
      return parseTableCtor();
    }
    return parseSuffixedExpr().readCode;
  };

  const parseExpr = (): string => {
    const parts: string[] = [];
    while (true) {
      while (peek() && UNARY_OPS.has(peek()!.value)) {
        const u = next().value;
        parts.push(u === "not" ? "not " : u);
      }
      parts.push(parseAtom());
      const opTok = peek();
      if (opTok && BINARY_OPS.has(opTok.value)) {
        const bop = next().value;
        parts.push(bop === "and" || bop === "or" ? ` ${bop} ` : bop);
      } else {
        break;
      }
    }
    return parts.join("");
  };

  const parseExprList = (): string[] => {
    const list: string[] = [parseExpr()];
    while (isOp(peek(), ",")) {
      next();
      list.push(parseExpr());
    }
    return list;
  };

  const parseStatement = (): string => {
    while (isOp(peek(), ";")) next();
    const t = peek();
    if (!t) return "";

    if (t.type === "kw") {
      if (t.value === "do") {
        next();
        pushScope();
        const body = parseBlock();
        expectKw("end");
        popScope();
        return `do\n${body}\nend`;
      }
      if (t.value === "while") {
        next();
        const cond = parseExpr();
        expectKw("do");
        pushScope();
        const body = parseBlock();
        expectKw("end");
        popScope();
        return `while ${cond} do\n${body}\nend`;
      }
      if (t.value === "repeat") {
        next();
        pushScope();
        const body = parseBlock();
        expectKw("until");
        const cond = parseExpr();
        popScope();
        return `repeat\n${body}\nuntil ${cond}`;
      }
      if (t.value === "if") {
        next();
        const branches: string[] = [];
        const cond0 = parseExpr();
        expectKw("then");
        pushScope();
        const body0 = parseBlock();
        popScope();
        branches.push(`if ${cond0} then\n${body0}`);
        while (isKw(peek(), "elseif")) {
          next();
          const c = parseExpr();
          expectKw("then");
          pushScope();
          const b = parseBlock();
          popScope();
          branches.push(`elseif ${c} then\n${b}`);
        }
        if (isKw(peek(), "else")) {
          next();
          pushScope();
          const eb = parseBlock();
          popScope();
          branches.push(`else\n${eb}`);
        }
        expectKw("end");
        return `${branches.join("\n")}\nend`;
      }
      if (t.value === "for") {
        next();
        const firstId = expectId();
        if (isOp(peek(), "=")) {
          next();
          const startExpr = parseExpr();
          expectOp(",");
          const endExpr = parseExpr();
          let stepPart = "";
          if (isOp(peek(), ",")) {
            next();
            stepPart = `,${parseExpr()}`;
          }
          expectKw("do");
          pushScope();
          const loopVar = declareLocal(firstId);
          const body = parseBlock();
          expectKw("end");
          popScope();
          return `for ${loopVar}=${startExpr},${endExpr}${stepPart} do\n${body}\nend`;
        } else {
          const names = [firstId];
          while (isOp(peek(), ",")) {
            next();
            names.push(expectId());
          }
          expectKw("in");
          const iters = parseExprList();
          expectKw("do");
          pushScope();
          const obfNames = names.map(declareLocal);
          const body = parseBlock();
          expectKw("end");
          popScope();
          return `for ${obfNames.join(",")} in ${iters.join(",")} do\n${body}\nend`;
        }
      }
      if (t.value === "local") {
        next();
        if (isKw(peek(), "function")) {
          next();
          const fnName = expectId();
          const obfFn = declareLocal(fnName);
          const fBody = parseFuncBody(false);
          return `local function ${obfFn}${fBody}`;
        }
        const names = [expectId()];
        while (isOp(peek(), ",")) {
          next();
          names.push(expectId());
        }
        let rhsPart = "";
        if (isOp(peek(), "=")) {
          next();
          rhsPart = `=${parseExprList().join(",")}`;
        }
        const obfNames = names.map(declareLocal);
        return `local ${obfNames.join(",")}${rhsPart}`;
      }
      if (t.value === "function") {
        next();
        const baseName = expectId();
        const localBase = resolveVar(baseName);
        let targetExpr = localBase ? localBase : `${vEnv1}[${decStr(baseName)}]`;
        let firstGlobalProp = !localBase;
        let isMethod = false;
        while (isOp(peek(), ".")) {
          next();
          const prop = expectId();
          if (firstGlobalProp) {
            targetExpr = `${gLookup(baseName)}[${decStr(prop)}]`;
            firstGlobalProp = false;
          } else {
            targetExpr = `${targetExpr}[${decStr(prop)}]`;
          }
        }
        if (isOp(peek(), ":")) {
          next();
          const meth = expectId();
          if (firstGlobalProp) {
            targetExpr = `${gLookup(baseName)}[${decStr(meth)}]`;
          } else {
            targetExpr = `${targetExpr}[${decStr(meth)}]`;
          }
          isMethod = true;
        }
        const fBody = parseFuncBody(isMethod);
        return `${targetExpr}=function${fBody}`;
      }
      if (t.value === "return") {
        next();
        if (isBlockEnd(peek()) || isOp(peek(), ";")) {
          if (isOp(peek(), ";")) next();
          return "return";
        }
        const exprs = parseExprList();
        if (isOp(peek(), ";")) next();
        return `return ${exprs.join(",")}`;
      }
      if (t.value === "break") {
        next();
        return "break";
      }
    }

    // Luau contextual 'continue' standalone statement
    if (
      t.type === "id" &&
      t.value === "continue" &&
      (isBlockEnd(peek(1)) || isOp(peek(1), ";") || (peek(1)?.type === "kw" && !isOp(peek(1), "(")))
    ) {
      next();
      return "continue";
    }

    // Assignment or Function Call Statement
    const first = parseSuffixedExpr();
    if (isOp(peek(), "=") || isOp(peek(), ",")) {
      const targets = [first.lvalueCode];
      while (isOp(peek(), ",")) {
        next();
        targets.push(parseSuffixedExpr().lvalueCode);
      }
      expectOp("=");
      const rhs = parseExprList();
      return `${targets.join(",")}=${rhs.join(",")}`;
    }
    if (peek() && COMPOUND_OPS.has(peek()!.value)) {
      const op = next().value;
      const rhs = parseExpr();
      return `${first.lvalueCode}${op}${rhs}`;
    }
    return first.readCode;
  };

  const parseBlock = (): string => {
    const stmts: string[] = [];
    while (!isBlockEnd(peek())) {
      while (isOp(peek(), ";")) next();
      if (isBlockEnd(peek())) break;
      const s = parseStatement();
      if (s) stmts.push(s);
    }
    return stmts.join("\n");
  };

  const body = parseBlock();
  if (pos < tokens.length) {
    throw new Error(`Unexpected trailing Lua token '${tokens[pos].value}'`);
  }

  // Register bootstrap string keys inside encrypted pool (zero plaintext names inside body)
  const slotGetgenv = registerBytes("u:getgenv", Array.from(Buffer.from("getgenv", "utf8")));
  const slotIslclosure = registerBytes("u:islclosure", Array.from(Buffer.from("islclosure", "utf8")));
  const slotIsfunctionhooked = registerBytes("u:isfunctionhooked", Array.from(Buffer.from("isfunctionhooked", "utf8")));
  const slotType = registerBytes("u:type", Array.from(Buffer.from("type", "utf8")));
  const slotFunction = registerBytes("u:function", Array.from(Buffer.from("function", "utf8")));

  // Shuffle & encrypt entire constant pool (rolling XOR + modular addition + affine mask)
  const allEntries = Array.from(strRegistry.values());
  const perm = Array.from({ length: allEntries.length }, (_, idx) => idx);
  for (let i = perm.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [perm[i], perm[j]] = [perm[j], perm[i]];
  }

  const stepKey = crypto.randomInt(3, 19);
  const seedKey = crypto.randomInt(17, 239);
  const shiftBias = crypto.randomInt(29, 97);

  const poolRows: string[] = new Array(allEntries.length);
  const slotByToken = new Map<string, string>();
  let renderedBody = body;

  for (let sIdx = 0; sIdx < perm.length; sIdx++) {
    const slot1Based = sIdx + 1;
    const entry = allEntries[perm[sIdx]];
    const slotKey = crypto.randomInt(11, 211);
    const maskedSlotKey = slotKey ^ ((slot1Based * 31) & 0xff);
    const x3 = (slot1Based * 43 + stepKey) & 0xff;

    const nums: number[] = [maskedSlotKey];
    for (let i = 0; i < entry.bytes.length; i++) {
      const p = i + 1;
      const rawB = entry.bytes[i] & 0xff;
      const x1 = (slotKey + p * stepKey) & 0xff;
      const x2 = (seedKey + slot1Based * 19 + p * 7) & 0xff;
      const u = ((rawB ^ x1) + x2) & 0xff;
      const enc = (u ^ x3) + shiftBias;
      nums.push(enc);
    }
    poolRows[sIdx] = `{${nums.join(",")}}`;
    slotByToken.set(entry.token, String(slot1Based));
  }

  for (const [token, slotStr] of slotByToken.entries()) {
    renderedBody = renderedBody.split(token).join(slotStr);
  }

  // Opaque anti-skid math predicates (computed accurately at generation time)
  const op1A = crypto.randomInt(23, 89), op1B = crypto.randomInt(7, 29), op1M = crypto.randomInt(5, 13);
  const op1R = (op1A * op1B) % op1M;
  const op2A = crypto.randomInt(31, 97), op2B = crypto.randomInt(11, 37), op2M = crypto.randomInt(7, 17);
  const op2R = (op2A * op2B) % op2M;

  const sGG = slotByToken.get(slotGetgenv)!;
  const sIL = slotByToken.get(slotIslclosure)!;
  const sIH = slotByToken.get(slotIsfunctionhooked)!;
  const sTP = slotByToken.get(slotType)!;
  const sFN = slotByToken.get(slotFunction)!;

  const hP = V(), hC = V(), hA = V(), hB = V();
  const hIdx = V(), hD = V(), hArr = V(), hSk = V(), hOut = V(), hX3 = V(), hK = V(), hPos = V(), hU = V(), hX2 = V(), hV = V(), hX1 = V(), hRes = V();
  const hGi = V(), hGk = V(), hGv = V(), hGg = V(), hGt = V();
  const hMo = V(), hMm = V(), hIh = V();

  const header = `if ((${op1A}*${op1B})%${op1M}~=${op1R}) then return end
local ${vStrLib},${vTblLib},${vGetfenvFn},${vGVar}=string,table,getfenv,_G
local ${vCharFn},${vConcatFn}=${vStrLib}.char,${vTblLib}.concat
local ${vEnv1}=(${vGetfenvFn} and ${vGetfenvFn}(1)) or ${vGVar}
local function ${vBxor}(${vArgTmp},${vTypeTmp})
  local ${hP},${hC}=1,0
  while ${vArgTmp}>0 or ${vTypeTmp}>0 do
    local ${hA},${hB}=${vArgTmp}%2,${vTypeTmp}%2
    if ${hA}~=${hB} then ${hC}=${hC}+${hP} end
    ${hP},${vArgTmp},${vTypeTmp}=${hP}*2,(${vArgTmp}-${hA})/2,(${vTypeTmp}-${hB})/2
  end
  return ${hC}
end
local ${vPool}={${poolRows.join(",")}}
local ${vCache}={}
local function ${vDecode}(${hIdx})
  local ${hD}=${vCache}[${hIdx}]
  if ${hD}~=nil then return ${hD} end
  local ${hArr}=${vPool}[${hIdx}]
  local ${hSk}=${vBxor}(${hArr}[1],(${hIdx}*31)%256)
  local ${hOut}={}
  local ${hX3}=(${hIdx}*43+${stepKey})%256
  for ${hK}=2,#${hArr} do
    local ${hPos}=${hK}-1
    local ${hU}=${vBxor}(${hArr}[${hK}]-${shiftBias},${hX3})
    local ${hX2}=(${seedKey}+${hIdx}*19+${hPos}*7)%256
    local ${hV}=(${hU}-${hX2})%256
    local ${hX1}=(${hSk}+${hPos}*${stepKey})%256
    ${hOut}[${hPos}]=${vCharFn}(${vBxor}(${hV},${hX1}))
  end
  local ${hRes}=${vConcatFn}(${hOut})
  ${vCache}[${hIdx}]=${hRes}
  return ${hRes}
end
local function ${vGlobalGet}(${hGi})
  local ${hGk}=${vDecode}(${hGi})
  local ${hGv}=${vEnv1}[${hGk}]
  if ${hGv}~=nil then return ${hGv} end
  local ${hGg}=${vEnv1}[${vDecode}(${sGG})]
  if ${hGg} then
    local ${hGt}=${hGg}()
    if ${hGt} and ${hGt}[${hGk}]~=nil then return ${hGt}[${hGk}] end
  end
  if ${vGVar} and ${vGVar}[${hGk}]~=nil then return ${vGVar}[${hGk}] end
  return nil
end
local function ${vMethodCall}(${hMo},${hMm},...)
  return ${hMo}[${hMm}](${hMo},...)
end
if ((${op2A}*${op2B})%${op2M}~=${op2R}) then return end
`;

  return header + renderedBody;
}

function isPreObfuscatedLayer3Blob(code: string): boolean {
  const trimmed = (code || "").trim();
  if (!trimmed || trimmed.length <= 4) return true;
  if (/^\s*if\s*\(\(\d+\s*\*\s*\d+\)\s*%\s*\d+\s*~=\s*\d+\)\s*then\s*return\s*end/i.test(trimmed)) return true;
  if (/local\s+_0x[0-9a-f]{4,}\s*=\s*\{\{/i.test(trimmed)) return true;
  if (trimmed.includes("local _0x") && trimmed.includes("string.char") && !trimmed.includes("DEFAULT_LAYER3") && trimmed.length > 25000 && !trimmed.includes("local STATE")) return true;
  return false;
}

// --- GLOBAL AUTO PROTECT (LAYER 1, 2, 3, 4) STATE & STORAGE ---
interface AutoProtectSettings {
  layer1Code: string;
  layer2Code: string;
  layer3Code: string;
  layer4Code: string;
}

let globalAutoProtect: AutoProtectSettings = {
  layer1Code: "",
  layer2Code: "",
  layer3Code: "",
  layer4Code: ""
};

async function loadGlobalAutoProtect(): Promise<AutoProtectSettings> {
  try {
    const sDoc = await getDoc(doc(db, "settings", "auto_protect"));
    if (sDoc.exists()) {
      const data = sDoc.data() as Partial<AutoProtectSettings>;
      globalAutoProtect = {
        layer1Code: data.layer1Code || "",
        layer2Code: data.layer2Code || "",
        layer3Code: data.layer3Code || "",
        layer4Code: data.layer4Code || ""
      };
    }
    if (!globalAutoProtect.layer3Code || isPreObfuscatedLayer3Blob(globalAutoProtect.layer3Code)) {
      globalAutoProtect.layer3Code = DEFAULT_LAYER3_PROTECTION_LUA;
      await setDoc(doc(db, "settings", "auto_protect"), globalAutoProtect);
    }
  } catch (e) {
    console.warn("Could not load auto_protect settings from Firestore:", e);
  }
  return globalAutoProtect;
}

async function saveGlobalAutoProtect(settings: AutoProtectSettings): Promise<boolean> {
  globalAutoProtect = {
    layer1Code: settings.layer1Code || "",
    layer2Code: settings.layer2Code || "",
    layer3Code: settings.layer3Code || "",
    layer4Code: settings.layer4Code || ""
  };
  try {
    await setDoc(doc(db, "settings", "auto_protect"), globalAutoProtect);
    return true;
  } catch (e) {
    console.error("Could not save auto_protect settings to Firestore:", e);
    return false;
  }
}
loadGlobalAutoProtect();

// LAYER 1: Starts 10-second strict timer and hands off to Layer 2
function generateLayer1Lua(
  scriptId: string,
  sessionId: string,
  nextToken: string,
  hostUrl: string,
  customCode?: string
): string {
  const customBlock = customCode && customCode.trim() ? `\n    pcall(function()\n${customCode}\n    end)\n` : "";
  const targetUrl = `${hostUrl}/raw/${scriptId}/${nextToken}`;
  const urlAssembly = buildScrambledUrlLua(targetUrl);

  const rawL1 = `pcall(function()
    local g = (getfenv and getfenv().game) or game
    if not g or not g.HttpGet then return end
    local load_fn = (getfenv and getfenv().loadstring) or loadstring
${customBlock}
    ${urlAssembly}

    local ok, content = pcall(function() return g:HttpGet(target_url) end)
    if not ok or not content or #content == 0 then return end

    local ok_load, next_fn = pcall(load_fn, content)
    content = nil
    target_url = nil
    if ok_load and type(next_fn) == "function" then
        if task and task.spawn then task.spawn(next_fn) elseif spawn then spawn(next_fn) else next_fn() end
    end
end)`;
  return obfuscateComplexLua(rawL1);
}

// LAYER 2: Security Checks & Handshake Loader -> hands off to Layer 3
function generateLayer2LuaWithToken(
  scriptId: string,
  sessionId: string,
  payloadToken: string,
  hostUrl: string,
  customCode?: string
): string {
  const customBlock = customCode && customCode.trim() ? `\n    pcall(function()\n${customCode}\n    end)\n` : "";
  const targetUrl = `${hostUrl}/raw/${scriptId}/${payloadToken}`;
  const urlAssembly = buildScrambledUrlLua(targetUrl);

  const rawL2 = `pcall(function()
    local g = (getfenv and getfenv().game) or game
    if not g or not g.HttpGet then return end
${customBlock}
    ${urlAssembly}

    local ok, content = pcall(function() return g:HttpGet(target_url) end)
    if not ok or not content or #content == 0 then return end

    local load_fn = (getfenv and getfenv().loadstring) or loadstring
    local ok_load, next_fn = pcall(load_fn, content)
    content = nil
    target_url = nil
    if ok_load and type(next_fn) == "function" then
        task.spawn(next_fn)
    end
end)`;
  return obfuscateComplexLua(rawL2);
}

// LAYER 3: Game Place ID Gate + 10s Anti-Spy/Anti-Exfil Protection -> hands off to Layer 4
function generateLayer3LuaWithToken(
  scriptId: string,
  sessionId: string,
  payloadToken: string,
  hostUrl: string,
  customCode?: string,
  pidKeys?: { pidKey1: number; pidKey2: number }
): string {
  const customBlock = customCode && customCode.trim() ? `\n    pcall(function()\n${customCode}\n    end)\n` : "";
  const targetUrl = `${hostUrl}/raw/${scriptId}/${payloadToken}`;
  const pingUrl = `${hostUrl}/raw/__hc?c=`;
  const pidVerifyAssembly = buildPlaceIdVerifyLua(pidKeys);
  const urlAssembly = buildScrambledUrlLua(targetUrl);

  const rawL3 = `pcall(function()
    local g = (getfenv and getfenv().game) or game
    if not g or not g.HttpGet then return end

    ${pidVerifyAssembly}
    local _ox_pu = "${pingUrl}"
${customBlock}
    _ox_pu = nil
    local _ox_ev = (type(getgenv) == "function" and getgenv()) or _G
    if (type(_ox_ev) == "table" and (rawget(_ox_ev, "_ox_lck_9f4a2c") == true or rawget(_ox_ev, "_ox_seal_7e1b") == true))
       or (type(_G) == "table" and (rawget(_G, "_ox_lck_9f4a2c") == true or rawget(_G, "_ox_seal_7e1b") == true))
       or (type(shared) == "table" and (rawget(shared, "_ox_lck_9f4a2c") == true or rawget(shared, "_ox_seal_7e1b") == true)) then
        return
    end
    ${urlAssembly}
    local _ox_ru = target_url .. _ox_vq
    _ox_vq = nil

    local ok, content = pcall(function() return g:HttpGet(_ox_ru) end)
    if (not ok or type(content) ~= "string" or #content == 0) and g.HttpGetAsync then
        ok, content = pcall(function() return g:HttpGetAsync(_ox_ru) end)
    end
    if not ok or type(content) ~= "string" or #content == 0 then
        local reqFn = request or http_request or (syn and syn.request) or (fluxus and fluxus.request) or (krnl and krnl.request) or (http and http.request)
        if type(reqFn) == "function" then
            local rOk, rRes = pcall(reqFn, { Url = _ox_ru, Method = "GET", Headers = { ["User-Agent"] = "Roblox/WinInet" } })
            if rOk and type(rRes) == "table" and type(rRes.Body) == "string" and #rRes.Body > 0 then
                ok = true
                content = rRes.Body
            end
        end
    end
    if not ok or type(content) ~= "string" or #content == 0 then return end

    local load_fn = (getfenv and getfenv().loadstring) or loadstring
    local ok_load, next_fn = pcall(load_fn, content)
    content = nil
    target_url = nil
    _ox_ru = nil
    if ok_load and type(next_fn) == "function" then
        if task and task.spawn then task.spawn(next_fn) elseif spawn then spawn(next_fn) else next_fn() end
    end
end)`;
  try {
    return obfuscateLayer3ProtectionLua(rawL3);
  } catch (err) {
    console.warn("Layer 3 AST obfuscator fallback:", err);
    return obfuscateComplexLua(rawL3);
  }
}

// LAYER 4: Fortress & Final Handshake Loader -> hands off to Layer 5 (actual script)
function generateLayer4LuaWithToken(
  scriptId: string,
  sessionId: string,
  payloadToken: string,
  hostUrl: string,
  customCode?: string
): string {
  const customBlock = customCode && customCode.trim() ? `\n    pcall(function()\n${customCode}\n    end)\n` : "";
  const targetUrl = `${hostUrl}/raw/${scriptId}/${payloadToken}`;
  const urlAssembly = buildScrambledUrlLua(targetUrl);

  const rawL4 = `pcall(function()
    local g = (getfenv and getfenv().game) or game
    if not g or not g.HttpGet then return end
${customBlock}
    ${urlAssembly}

    local ok, content = pcall(function() return g:HttpGet(target_url) end)
    if not ok or not content or #content == 0 then return end

    local load_fn = (getfenv and getfenv().loadstring) or loadstring
    local ok_load, final_fn = pcall(load_fn, content)
    content = nil
    target_url = nil
    if ok_load and type(final_fn) == "function" then
        task.spawn(final_fn)
    end
end)`;
  return obfuscateComplexLua(rawL4);
}

// LAYER 5: The authentic user target script in raw un-obfuscated form (Runs indefinitely!)
function generateLayer5Lua(scriptId: string, actualCode: string, hostUrl: string): string {
  return `pcall(function()
${actualCode}
end)
`;
}

// Slugify script title for clean, human-readable, and deterministic raw URLs (no random chars!)
function slugifyScriptName(title: string): string {
  if (!title) return "";
  let s = title.trim().toLowerCase();
  // Turkish character normalization
  s = s.replace(/ğ/g, 'g')
       .replace(/ü/g, 'u')
       .replace(/ş/g, 's')
       .replace(/ı/g, 'i')
       .replace(/ö/g, 'o')
       .replace(/ç/g, 'c');
  // Replace symbols/spaces with hyphen
  s = s.replace(/[^a-z0-9_-]+/g, '-');
  // Collapse consecutive hyphens
  s = s.replace(/-+/g, '-');
  // Remove leading/trailing hyphens
  s = s.replace(/^-+|-+$/g, '');
  return s;
}

// ⚡ OTOMATİK SÜREÇ: WEAREDEVS OBFUSCATE -> PASTEFY UPLOAD
app.post('/api/v1/create-secure-script', requireAdmin, async (req, res) => {
    const { rawCode, scriptPassword, layer1Code, layer2Code, layer3Code, layer4Code, allowedPlaceIds } = req.body;
    let title = (req.body.title || req.body.scriptTitle || "").trim();
    if (!title) {
        res.status(400).json({ success: false, error: "Script adı gereklidir! Lütfen geçerli bir script adı girin." });
        return;
    }

    const parsedPlaceIds = parseAllowedPlaceIds(allowedPlaceIds);
    if (!parsedPlaceIds.valid) {
        res.status(400).json({ success: false, error: parsedPlaceIds.error || "Invalid Game Place IDs." });
        return;
    }

    const scriptSlug = slugifyScriptName(title);
    if (!scriptSlug) {
        res.status(400).json({ success: false, error: "Geçersiz script adı! Lütfen harf veya rakam içeren bir ad girin." });
        return;
    }

    // UNIQUE SCRIPT NAME CHECK: Asla iki tane script aynı adı almasın!
    const existingScript = await getScriptById(scriptSlug);
    if (existingScript) {
        res.status(400).json({ success: false, error: "Bu script adı zaten kullanımda! Lütfen farklı bir script adı girin." });
        return;
    }

    const allScripts = await readScripts();
    const isDuplicateTitle = allScripts.some(s => 
        s.id.toLowerCase() === scriptSlug.toLowerCase() || 
        s.title.trim().toLowerCase() === title.toLowerCase()
    );
    if (isDuplicateTitle) {
        res.status(400).json({ success: false, error: "Bu script adı zaten kullanımda! Lütfen farklı bir script adı girin." });
        return;
    }

    // Script adı doğrudan raw URL ID'si olarak atanır (Rastgele karakter yok!)
    const scriptId = scriptSlug;

    try {
        const pastefyRawUrl = `local-fallback`;

        tokenStorage.set(scriptId, { 
            token: "", 
            expires: 0,
            pasteUrl: pastefyRawUrl,
            password: scriptPassword
        });

        const newScript: ScriptItem = {
            id: scriptId,
            title: title.trim(),
            description: "",
            code: rawCode,
            layer1Code: layer1Code || "",
            layer2Code: layer2Code || "",
            layer3Code: layer3Code || "",
            layer4Code: layer4Code || "",
            passwordHash: scriptPassword || "",
            createdAt: new Date().toISOString(),
            views: 0,
            antiScrapeEnabled: true,
            blockBrowsers: true,
            customHeaderRequired: "",
            allowedPlaceIds: parsedPlaceIds.ids,
            ownerId: "system"
        };
        (newScript as any).pastefyUrl = pastefyRawUrl;

        await createScript(newScript);

        const protoHeader = String(req.headers['x-forwarded-proto'] || '').toLowerCase();
        const protocol = req.secure || protoHeader.includes('https') ? 'https' : 'http';
        const host = req.headers.host || "yourdomain.com";

        // Kullanıcıya teslim edilecek nihai loadstring linki (Script adı ile)
        const finalLoadstring = `loadstring(game:HttpGet("${protocol}://${host}/raw/${scriptId}"))()`;
        res.status(200).json({ success: true, scriptId, loadstring: finalLoadstring });

    } catch (error: any) {
        console.error("API Entegrasyon Hatası!", error);
        res.status(500).json({ success: false, error: "API Entegrasyon Hatası! " + error.message });
    }
});

// 🧹 BLACKLIST VE IP BAN TEMİZLEME MERKEZİ
app.all('/api/v1/clear-blacklist', requireAdmin, (req, res) => {
    blockedIps.clear();
    temporarySkidLocks.clear();
    console.log("[OXIREUN] Blacklist and IP lock lists permanently cleared.");
    res.json({ success: true, message: "Blacklist and IP ban lists have been completely cleared. IP bans are disabled." });
});

// 😈 ULTRA GÜÇLÜ NUKE ENTEGRASYONU - SKID / HOOK ALARM MERKEZİ
app.get('/api/v1/trigger-nuke', (req, res) => {
    const { sid, session, reason } = req.query;
    const clientIp = (req.headers["x-forwarded-for"] as string || req.socket.remoteAddress || "").split(",")[0].trim();
    const cleanIp = clientIp.replace(/[^a-f0-9.:]/gi, "");

    console.warn(`[OXIREUN NUKE TRIGGERED] IP: ${cleanIp}, Session: ${session}, ScriptId: ${sid}, Reason: ${reason}`);

    if (session && typeof session === "string") {
        const sess = activeSecuritySessions.get(session);
        if (sess) {
            sess.isFlaggedAsSkid = true;
            sess.skidReason = String(reason || "hook_detected");
        }
    }

    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send(generateHoneypotTrapPayloadLua(String(reason || "HOOK_DETECTED")));
});

function hasExplicitRobloxSignal(req: express.Request): boolean {
    const ua = String(req.headers["user-agent"] || "").toLowerCase();
    return (
        ua.includes("roblox") ||
        ua.includes("wininet") ||
        ua.includes("winhttp") ||
        ua.includes("studio") ||
        ua.includes("rc7") ||
        ua.includes("synapse") ||
        ua.includes("krnl") ||
        ua.includes("fluxus") ||
        ua.includes("celery") ||
        ua.includes("solara") ||
        ua.includes("codex") ||
        ua.includes("delta") ||
        ua.includes("macsploit") ||
        ua.includes("arceus") ||
        ua.includes("hydrogen") ||
        ua.includes("wave") ||
        ua.includes("xeno") ||
        ua.includes("velocity") ||
        ua.includes("potassium") ||
        ua.includes("trigon") ||
        ua.includes("evon") ||
        ua.includes("vega") ||
        ua.includes("madium") ||
        ua.includes("maduim") ||
        /\breal\b/.test(ua) ||
        (ua.includes("real") && !ua.includes("unreal") && !ua.includes("realme") && !ua.includes("mozilla/")) ||
        ua.includes("volt") ||
        ua.includes("volcano") ||
        ua.includes("athena") ||
        ua.includes("sirhurt") ||
        ua.includes("lynx") ||
        ua.includes("lucid") ||
        ua.includes("isaeva") ||
        ua.includes("cryptic") ||
        ua.includes("ronix") ||
        ua.includes("swift") ||
        ua.includes("opiumware") ||
        ua.includes("kawai") ||
        ua.includes("executor") ||
        ua.includes("exploit") ||
        req.headers["roblox-place-id"] !== undefined ||
        req.headers["x-roblox-place-id"] !== undefined ||
        req.headers["x-roblox-user-id"] !== undefined ||
        req.headers["syn-fingerprint"] !== undefined ||
        req.headers["krnl-fingerprint"] !== undefined ||
        req.headers["sentinel-user-agent"] !== undefined ||
        req.headers["exploit-user-agent"] !== undefined ||
        Object.keys(req.headers).some(h => {
            const lower = h.toLowerCase();
            return lower.includes("roblox") || lower.includes("exploit") || lower.includes("fingerprint");
        })
    );
}

function hasForbiddenAutomationOrBotSignal(req: express.Request): boolean {
    const ua = String(req.headers["user-agent"] || "").toLowerCase().trim();
    const accept = String(req.headers["accept"] || "").toLowerCase();
    const secFetchMode = String(req.headers["sec-fetch-mode"] || "").toLowerCase();
    const secFetchDest = String(req.headers["sec-fetch-dest"] || "").toLowerCase();
    const xRequestedWith = String(req.headers["x-requested-with"] || "").toLowerCase();

    // 1. Empty or blank User-Agent is blocked
    if (!ua || ua.length === 0) {
        return true;
    }

    // 2. Python clients, libraries & wrappers
    if (
        ua.includes("python") ||
        ua.includes("requests") ||
        ua.includes("urllib") ||
        ua.includes("aiohttp") ||
        ua.includes("httpx") ||
        ua.includes("scrapy") ||
        ua.includes("pycurl") ||
        ua.includes("cloudscraper") ||
        ua.includes("curl_cffi")
    ) {
        return true;
    }

    // 3. Browser automation & headless browsers
    if (
        ua.includes("playwright") ||
        ua.includes("puppeteer") ||
        ua.includes("selenium") ||
        ua.includes("phantomjs") ||
        ua.includes("headless") ||
        ua.includes("jsdom") ||
        ua.includes("webdriver") ||
        ua.includes("nightwatch") ||
        ua.includes("cypress") ||
        ua.includes("electron")
    ) {
        return true;
    }

    // 4. CLI, scripts & developer HTTP clients
    if (
        /\bcurl\b/.test(ua) ||
        ua.includes("curl/") ||
        ua.includes("wget") ||
        ua.includes("httpie") ||
        ua.includes("axios") ||
        ua.includes("node-fetch") ||
        ua.includes("undici") ||
        ua.includes("got/") ||
        ua.includes("superagent") ||
        ua.includes("go-http-client") ||
        ua.includes("reqwest") ||
        ua.includes("okhttp") ||
        ua.includes("apache-httpclient") ||
        ua.includes("java/") ||
        ua.includes("php/") ||
        ua.includes("ruby") ||
        ua.includes("perl") ||
        ua.includes("powershell") ||
        ua.includes("postman") ||
        ua.includes("insomnia")
    ) {
        return true;
    }

    // 5. Scrapers, crawlers, spiders & search/AI bots
    if (
        ua.includes("googlebot") ||
        ua.includes("bingbot") ||
        ua.includes("yandex") ||
        ua.includes("baiduspider") ||
        ua.includes("duckduckbot") ||
        ua.includes("applebot") ||
        ua.includes("semrushbot") ||
        ua.includes("ahrefsbot") ||
        ua.includes("petalbot") ||
        ua.includes("mj12bot") ||
        ua.includes("bytespider") ||
        ua.includes("gptbot") ||
        ua.includes("claudebot") ||
        ua.includes("oai-searchbot") ||
        ua.includes("perplexitybot") ||
        ua.includes("ccbot") ||
        ua.includes("diffbot") ||
        ua.includes("ia_archiver") ||
        ua.includes("discordbot") ||
        ua.includes("telegrambot") ||
        ua.includes("slackbot") ||
        ua.includes("twitterbot") ||
        ua.includes("whatsapp") ||
        ua.includes("facebookexternalhit") ||
        ua.includes("facebot") ||
        ua.includes("linkedinbot") ||
        ua.includes("pinterest") ||
        ua.includes("embedly") ||
        ua.includes("crawler") ||
        ua.includes("spider") ||
        ua.includes("scraper") ||
        /\bbots?\b/.test(ua)
    ) {
        return true;
    }

    // 6. Programmatic browser fetch/xhr on raw endpoints
    if (
        secFetchMode === "cors" ||
        secFetchDest === "empty" ||
        xRequestedWith === "xmlhttprequest"
    ) {
        return true;
    }

    return false;
}

function isLegitHumanBrowserDocumentNav(req: express.Request): boolean {
    const ua = String(req.headers["user-agent"] || "").toLowerCase();
    const accept = String(req.headers["accept"] || "").toLowerCase();
    const secFetchMode = String(req.headers["sec-fetch-mode"] || "").toLowerCase();
    const secFetchDest = String(req.headers["sec-fetch-dest"] || "").toLowerCase();
    const upgradeInsecure = String(req.headers["upgrade-insecure-requests"] || "").trim();

    const isExplicitHtmlNav =
        secFetchDest === "document" ||
        secFetchMode === "navigate" ||
        (accept.includes("text/html") && !accept.includes("*/*")) ||
        upgradeInsecure === "1";

    if (hasExplicitRobloxSignal(req) && !isExplicitHtmlNav) {
        return false;
    }

    if (isExplicitHtmlNav) {
        return true;
    }

    if (secFetchDest === "document" || secFetchMode === "navigate" || upgradeInsecure === "1") {
        return true;
    }

    if (accept.includes("text/html") || accept.includes("application/xhtml+xml")) {
        return true;
    }

    const hasBrowserEngine =
        ua.includes("mozilla/") &&
        (ua.includes("chrome/") ||
            ua.includes("safari/") ||
            ua.includes("firefox/") ||
            ua.includes("edg/") ||
            ua.includes("edge/") ||
            ua.includes("opr/") ||
            ua.includes("opera") ||
            ua.includes("samsungbrowser") ||
            ua.includes("ucbrowser") ||
            ua.includes("crios") ||
            ua.includes("fxios"));

    if (hasBrowserEngine && !accept.includes("*/*")) {
        return true;
    }

    return false;
}

function isBrowserOrBotRequest(req: express.Request): boolean {
    return hasForbiddenAutomationOrBotSignal(req) || isLegitHumanBrowserDocumentNav(req);
}

function renderBrowserRawGateHtml(): string {
    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no" />
  <title>oxireun</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@500;600;700&display=swap" rel="stylesheet" />
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    html, body {
      height: 100vh;
      height: 100dvh;
      max-height: 100dvh;
      width: 100%;
      overflow: hidden;
      overscroll-behavior: none;
      background-color: #0b0214;
      color: #f8effa;
      font-family: "Plus Jakarta Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      -webkit-font-smoothing: antialiased;
    }
    body {
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
      background-image:
        radial-gradient(640px circle at 22% 20%, rgba(168, 85, 247, 0.22), transparent 62%),
        radial-gradient(600px circle at 78% 80%, rgba(236, 72, 153, 0.20), transparent 60%),
        linear-gradient(155deg, #0b0214 0%, #160529 52%, #1d0728 100%);
    }
    .panel {
      width: 100%;
      max-width: 420px;
      max-height: calc(100dvh - 32px);
      padding: 36px 32px 28px;
      border-radius: 22px;
      background: rgba(20, 7, 36, 0.86);
      border: 1px solid rgba(236, 72, 153, 0.24);
      box-shadow:
        0 24px 64px rgba(0, 0, 0, 0.55),
        0 0 48px rgba(168, 85, 247, 0.14),
        inset 0 1px 0 rgba(255, 255, 255, 0.08);
      backdrop-filter: blur(18px);
      -webkit-backdrop-filter: blur(18px);
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 24px;
    }
    .actions {
      width: 100%;
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 14px;
    }
    @media (max-width: 420px) {
      .actions {
        grid-template-columns: 1fr;
      }
    }
    .social-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 10px;
      min-height: 52px;
      padding: 14px 20px;
      border-radius: 14px;
      text-decoration: none;
      font-size: 15px;
      font-weight: 600;
      letter-spacing: 0.01em;
      color: #ffffff;
      white-space: nowrap;
      cursor: pointer;
      border: 1px solid rgba(244, 114, 182, 0.34);
      background: linear-gradient(135deg, rgba(139, 92, 246, 0.92) 0%, rgba(236, 72, 153, 0.92) 100%);
      box-shadow:
        0 10px 26px rgba(168, 85, 247, 0.26),
        inset 0 1px 0 rgba(255, 255, 255, 0.22);
      transition: transform 160ms cubic-bezier(0.16, 1, 0.3, 1), filter 160ms ease, box-shadow 160ms ease;
    }
    .social-btn--yt {
      background: linear-gradient(135deg, rgba(236, 72, 153, 0.94) 0%, rgba(147, 51, 234, 0.94) 100%);
      border-color: rgba(232, 121, 249, 0.36);
    }
    .social-btn:hover {
      transform: translateY(-2px);
      filter: brightness(1.08);
      box-shadow:
        0 14px 32px rgba(236, 72, 153, 0.34),
        inset 0 1px 0 rgba(255, 255, 255, 0.28);
    }
    .social-btn:active {
      transform: translateY(0) scale(0.98);
    }
    .social-btn:focus-visible {
      outline: 2px solid #f472b6;
      outline-offset: 3px;
    }
    .social-btn svg {
      width: 21px;
      height: 21px;
      flex-shrink: 0;
    }
    .credit {
      font-size: 13px;
      font-weight: 500;
      color: rgba(245, 208, 254, 0.78);
      letter-spacing: 0.02em;
      text-align: center;
    }
    @media (prefers-reduced-motion: reduce) {
      .social-btn { transition: none; }
      .social-btn:hover, .social-btn:active { transform: none; }
    }
  </style>
</head>
<body>
  <main class="panel">
    <div class="actions">
      <a
        id="btn-discord"
        class="social-btn"
        href="https://discord.gg/qgV6v9WcE9"
        rel="noopener noreferrer"
      >
        <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
          <path d="M20.317 4.37a19.791 19.791 0 0 0-4.885-1.515.074.074 0 0 0-.079.037c-.21.375-.444.864-.608 1.25a18.27 18.27 0 0 0-5.487 0 12.64 12.64 0 0 0-.617-1.25.077.077 0 0 0-.079-.037A19.736 19.736 0 0 0 3.677 4.37a.07.07 0 0 0-.032.027C.533 9.046-.32 13.58.099 18.057a.082.082 0 0 0 .031.057 19.9 19.9 0 0 0 5.993 3.03.078.078 0 0 0 .084-.028 14.09 14.09 0 0 0 1.226-1.994.076.076 0 0 0-.041-.106 13.107 13.107 0 0 1-1.872-.892.077.077 0 0 1-.008-.128 10.2 10.2 0 0 0 .372-.292.074.074 0 0 1 .077-.01c3.928 1.793 8.18 1.793 12.062 0a.074.074 0 0 1 .078.01c.12.098.246.198.373.292a.077.077 0 0 1-.006.127 12.299 12.299 0 0 1-1.873.892.077.077 0 0 0-.041.107c.36.698.772 1.362 1.225 1.993a.076.076 0 0 0 .084.028 19.839 19.839 0 0 0 6.002-3.03.077.077 0 0 0 .032-.054c.5-5.177-.838-9.674-3.549-13.66a.061.061 0 0 0-.031-.028zM8.02 15.33c-1.183 0-2.157-1.085-2.157-2.419 0-1.333.956-2.419 2.157-2.419 1.21 0 2.176 1.096 2.157 2.42 0 1.333-.956 2.418-2.157 2.418zm7.975 0c-1.183 0-2.157-1.085-2.157-2.419 0-1.333.955-2.419 2.157-2.419 1.21 0 2.176 1.096 2.157 2.42 0 1.333-.946 2.418-2.157 2.418z"/>
        </svg>
        <span>Discord</span>
      </a>
      <a
        id="btn-youtube"
        class="social-btn social-btn--yt"
        href="https://youtube.com/@oxireunn?si=S0wXYpSBX3RAs2MB"
        rel="noopener noreferrer"
      >
        <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
          <path d="M23.498 6.186a3.016 3.016 0 0 0-2.122-2.136C19.505 3.545 12 3.545 12 3.545s-7.505 0-9.377.505A3.017 3.017 0 0 0 .502 6.186C0 8.07 0 12 0 12s0 3.93.502 5.814a3.016 3.016 0 0 0 2.122 2.136c1.871.505 9.376.505 9.376.505s7.505 0 9.377-.505a3.015 3.015 0 0 0 2.122-2.136C24 15.93 24 12 24 12s0-3.93-.502-5.814zM9.545 15.568V8.432L15.818 12l-6.273 3.568z"/>
        </svg>
        <span>YouTube</span>
      </a>
    </div>
    <p class="credit">credit to oxireun</p>
  </main>
  <script>
    (function () {
      var discordWeb = "https://discord.gg/qgV6v9WcE9";
      var discordApp = "discord://discord.com/invite/qgV6v9WcE9";
      var ytWeb = "https://youtube.com/@oxireunn?si=S0wXYpSBX3RAs2MB";

      function openAppWithFallback(appUrl, fallbackUrl) {
        var switched = false;
        var timer = null;
        function markSwitched() {
          if (document.hidden || !document.hasFocus()) {
            switched = true;
            if (timer) clearTimeout(timer);
          }
        }
        document.addEventListener("visibilitychange", markSwitched, { once: true });
        window.addEventListener("pagehide", function () { switched = true; if (timer) clearTimeout(timer); }, { once: true });
        window.addEventListener("blur", function () { switched = true; if (timer) clearTimeout(timer); }, { once: true });
        timer = setTimeout(function () {
          if (!switched && !document.hidden) {
            window.location.href = fallbackUrl;
          }
        }, 850);
        window.location.href = appUrl;
      }

      document.getElementById("btn-discord").addEventListener("click", function (e) {
        e.preventDefault();
        openAppWithFallback(discordApp, discordWeb);
      });

      document.getElementById("btn-youtube").addEventListener("click", function (e) {
        e.preventDefault();
        var ua = navigator.userAgent || "";
        if (/android/i.test(ua)) {
          window.location.href =
            "intent://www.youtube.com/@oxireunn?si=S0wXYpSBX3RAs2MB#Intent;package=com.google.android.youtube;scheme=https;S.browser_fallback_url=" +
            encodeURIComponent(ytWeb) +
            ";end";
          return;
        }
        if (/iphone|ipad|ipod/i.test(ua)) {
          openAppWithFallback("youtube://www.youtube.com/@oxireunn?si=S0wXYpSBX3RAs2MB", ytWeb);
          return;
        }
        window.location.href = ytWeb;
      });
    })();
  </script>
</body>
</html>`;
}

// 🔄 DİNAMİK RAW ENDPOINT (ZİNCİR TOKEN VE 10 SANİYE KATI ZAMANLAYICI KONTROLÜ)
app.get(['/raw', '/raw/', '/raw/:scriptId', '/raw/:scriptId/:token'], async (req, res) => {
    if (hasForbiddenAutomationOrBotSignal(req)) {
        res.status(403).setHeader("Content-Type", "text/plain; charset=utf-8");
        res.send("Forbidden");
        return;
    }
    if (isLegitHumanBrowserDocumentNav(req)) {
        res.status(200).setHeader("Content-Type", "text/html; charset=utf-8");
        res.send(renderBrowserRawGateHtml());
        return;
    }
    if (!hasExplicitRobloxSignal(req)) {
        res.status(403).setHeader("Content-Type", "text/plain; charset=utf-8");
        res.send("Forbidden");
        return;
    }

    const scriptId = String(req.params.scriptId || "").trim();
    if (!scriptId) {
        res.status(404).setHeader("Content-Type", "text/plain; charset=utf-8");
        res.send("error 404");
        return;
    }

    if (scriptId === "__hc") {
        const c = String(req.query.c || "ok").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 48);
        res.status(200).setHeader("Content-Type", "text/plain; charset=utf-8");
        res.send(`local _p = "${c}"\nreturn _p`);
        return;
    }

    const clientToken = String(req.params.token || req.query.d || req.query.t || req.query.token || "").trim();

    try {
        const script = await getScriptById(scriptId);
        if (!script) {
            res.status(404).setHeader("Content-Type", "text/plain; charset=utf-8");
            res.send("error 404");
            return;
        }

        const clientIp = (req.headers["x-forwarded-for"] as string || req.socket.remoteAddress || "").split(",")[0].trim();
        const cleanIp = clientIp.replace(/[^a-f0-9.:]/gi, "");

        // 🍯 HONEYPOT BAIT INTERCEPTOR: Scrapers/dumpers accessing decoy bait
        if (req.query.honeypot === "true" || req.query.honeypot === "1" || req.query.bait === "true") {
            console.warn(`[OXIREUN HONEYPOT BAIT HIT] IP: ${cleanIp}, Script: ${scriptId}`);
            res.setHeader("Content-Type", "text/plain; charset=utf-8");
            res.send(generateHoneypotTrapPayloadLua("HONEYPOT_BAIT_TRIGGERED"));
            return;
        }

        // Increment view count
        updateScript(script.id, { views: (script.views || 0) + 1 }).catch(() => {});

        const protoHeader = String(req.headers['x-forwarded-proto'] || '').toLowerCase();
        const protocol = req.secure || protoHeader.includes('https') ? 'https' : 'http';
        const host = req.headers.host || "yourdomain.com";
        const hostUrl = `${protocol}://${host}`;

        const effectiveL1 = (script.layer1Code && script.layer1Code.trim()) || globalAutoProtect.layer1Code || "";
        const effectiveL2 = (script.layer2Code && script.layer2Code.trim()) || globalAutoProtect.layer2Code || "";
        const effectiveL3 = (script.layer3Code && script.layer3Code.trim()) || globalAutoProtect.layer3Code || "";
        const effectiveL4 = (script.layer4Code && script.layer4Code.trim()) || globalAutoProtect.layer4Code || "";

        // SERVER-SIDE ALLOWED GAME PLACE ID ENFORCEMENT (Empty = Universal)
        const allowedIds = Array.isArray(script.allowedPlaceIds)
            ? script.allowedPlaceIds.map(v => String(v).trim()).filter(v => /^\d+$/.test(v))
            : [];
        const hasPlaceRestriction = allowedIds.length > 0;
        const rawHeaderPlaceId = String(req.headers["roblox-place-id"] || req.headers["x-roblox-place-id"] || "").trim();

        // If executor sent a Roblox Place ID header and it's NOT in the allowed list -> immediate 404!
        if (hasPlaceRestriction && rawHeaderPlaceId) {
            if (!/^\d+$/.test(rawHeaderPlaceId) || !allowedIds.includes(rawHeaderPlaceId)) {
                res.status(404).setHeader("Content-Type", "text/plain; charset=utf-8");
                res.send("error 404");
                return;
            }
        }

        // =========================================================================
        // CASE A: Client provides a token -> Processing L2, L3 (PlaceId Gate), L4, or L5 (Normal Script)
        // =========================================================================
        if (clientToken) {
            // STRICT 10-SECOND TIMEOUT (from Layer 1 run) & SINGLE-USE SIGNED TOKEN CHECK
            const signedCheck = verifySignedLayerToken(clientToken, scriptId);
            if (signedCheck.valid && signedCheck.layer) {
                const currentSessionId = signedCheck.sessionId || ("sess_" + crypto.randomBytes(8).toString("hex"));

                // Layer 4 is ONLY issued by Layer 3 (which embeds the Game Place ID proof ?v=)
                if (signedCheck.layer === "L4" && hasPlaceRestriction) {
                    const decodedPid = decodePlaceIdProof(req.query.v, signedCheck.pidKey1!, signedCheck.pidKey2!);
                    const headerMismatch = Boolean(rawHeaderPlaceId && decodedPid !== rawHeaderPlaceId);
                    if (!decodedPid || !allowedIds.includes(decodedPid) || headerMismatch) {
                        purgeLoaderSession(currentSessionId);
                        res.status(404).setHeader("Content-Type", "text/plain; charset=utf-8");
                        res.send("error 404");
                        return;
                    }
                    const sess = activeLoaderSessions.get(currentSessionId);
                    if (sess) {
                        sess.placeIdVerified = true;
                    }
                }

                // Layer 5 (the real script) CANNOT be delivered unless Layer 3 Place ID check succeeded in this session
                if (signedCheck.layer === "L5" && hasPlaceRestriction && !signedCheck.placeIdVerified) {
                    purgeLoaderSession(currentSessionId);
                    res.status(404).setHeader("Content-Type", "text/plain; charset=utf-8");
                    res.send("error 404");
                    return;
                }

                res.setHeader("Content-Type", "text/plain; charset=utf-8");

                if (signedCheck.layer === "L2") {
                    const l3Tok = createSignedLayerToken(scriptId, "L3", currentSessionId);
                    res.send(
                        generateLayer2LuaWithToken(
                            scriptId,
                            currentSessionId,
                            l3Tok.token,
                            hostUrl,
                            effectiveL2
                        )
                    );
                    return;
                }
                if (signedCheck.layer === "L3") {
                    const l4Tok = createSignedLayerToken(scriptId, "L4", currentSessionId);
                    res.send(
                        generateLayer3LuaWithToken(
                            scriptId,
                            currentSessionId,
                            l4Tok.token,
                            hostUrl,
                            effectiveL3,
                            hasPlaceRestriction ? { pidKey1: l4Tok.pidKey1, pidKey2: l4Tok.pidKey2 } : undefined
                        )
                    );
                    return;
                }
                if (signedCheck.layer === "L4") {
                    const l5Tok = createSignedLayerToken(scriptId, "L5", currentSessionId);
                    res.send(
                        generateLayer4LuaWithToken(
                            scriptId,
                            currentSessionId,
                            l5Tok.token,
                            hostUrl,
                            effectiveL4
                        )
                    );
                    return;
                }
                if (signedCheck.layer === "L5") {
                    res.send(generateLayer5Lua(scriptId, script.code, hostUrl));
                    return;
                }
            }

            // STRICT 10-SECOND RULE & SINGLE-USE: If token is consumed, expired (>10s from Layer 1), or invalid -> ERROR 404!
            res.status(404).setHeader("Content-Type", "text/plain; charset=utf-8");
            res.send("error 404");
            return;
        }

        // =========================================================================
        // CASE B: Layer 1 (No token parameter)
        //   - Starts the strict 10-second countdown for Layers 2, 3, 4, and 5!
        // =========================================================================
        const sessionId = "sess_" + crypto.randomBytes(8).toString("hex");
        const now = Date.now();
        activeLoaderSessions.set(sessionId, {
            sessionId,
            scriptId,
            createdAt: now,
            expiresAt: now + LOADER_SESSION_TTL_MS, // EXACTLY 10 SECONDS TOTAL TIMEOUT!
            consumedLayers: new Set<string>(),
            placeIdVerified: !hasPlaceRestriction
        });

        res.setHeader("Content-Type", "text/plain; charset=utf-8");

        const l2Tok = createSignedLayerToken(scriptId, "L2", sessionId);
        const layer1Code = generateLayer1Lua(
            scriptId,
            sessionId,
            l2Tok.token,
            hostUrl,
            effectiveL1
        );
        res.send(layer1Code);
        return;

    } catch (error: any) {
        console.error("Error in raw script loader handler:", error.message);
        res.status(500).setHeader("Content-Type", "text/plain; charset=utf-8");
        res.send("Internal Server Error");
    }
});

app.all('/raw/*', (req, res) => {
    if (isBrowserOrBotRequest(req)) {
        res.status(200).setHeader("Content-Type", "text/html; charset=utf-8");
        res.send(renderBrowserRawGateHtml());
        return;
    }
    res.status(404).setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send("error 404");
});

// 🔄 DOĞRULAMA VE FETCH ENDPOINT (Admin Only)
app.post('/api/v1/verify-and-fetch', requireAdmin, async (req, res) => {
    const { id } = req.body;
    const dbScript = await getScriptById(id);
    if (!dbScript) {
        res.status(404).json({ success: false, error: "Payload not found" });
        return;
    }
    res.status(200).json({ success: true, pasteContent: dbScript.code });
});

// Operation type tracker for zero-trust compliance
enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
  }
}

// Error handling helper conforming to specifications
function handleFirestoreError(error: any, operationType: OperationType, path: string | null) {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: null,
      email: null,
      emailVerified: null,
      isAnonymous: null
    },
    operationType,
    path
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

interface UserItem {
  id: string; // This aligns with userId field
  username: string;
  usernameLower?: string;
  email: string;
  passwordHash: string;
  createdAt: string;
}

interface ScriptItem {
  id: string;
  title: string;
  description: string;
  code: string;
  layer1Code?: string;
  layer2Code?: string;
  layer3Code?: string;
  layer4Code?: string;
  passwordHash: string; // Raw or hashed password kilit anahtari
  createdAt: string;
  views: number;
  antiScrapeEnabled: boolean;
  blockBrowsers: boolean;
  customHeaderRequired: string;
  allowedPlaceIds?: string[];
  ownerId?: string | null;
}

const DEFAULT_SCRIPT: ScriptItem = {
  id: "ketamine-killer",
  title: "The Ketamine Killer - Instant Shutdown Edition",
  description: "Advanced anti-tamper and anti-sniffer protection system for Roblox scripts.",
  passwordHash: "oxireun123",
  createdAt: new Date().toISOString(),
  views: 124,
  antiScrapeEnabled: true,
  blockBrowsers: true,
  customHeaderRequired: "",
  ownerId: "system",
  code: `pcall(function()
    -- [[ THE KETAMINE KILLER - SECURE INTEGRATION EDITION ]] --
    local ANA_LINK = "https://raw.githubusercontent.com/oxireun/rrrrre/refs/heads/main/Hmm.lua"
    local TARGET_ID = "ketamine-killer"

    local _env = (getgenv and getgenv()) or _G or shared
    local _game = game
    local HttpGet = _game.HttpGet
    local typeof = typeof or type

    -- [ 1. ABSOLUTE CRASH / NUKE FUNCTION ]
    local function __CRASH__()
        pcall(function() _game:Shutdown() end)
        pcall(function() (_game["Shutdown"])(_game) end)
        pcall(function() local s = _game.Shutdown; s(_game) end)
        task.spawn(function()
            local b = {}
            while true do
                b[#b+1] = string.rep("\\255", 1000000)
                local function f() f() end
                f()
            end
        end)
        local b = {}
        while true do
            b[#b+1] = string.rep("\\255", 1000000)
            local function f() f() end
            f()
        end
    end

    -- [ 2. METATABLE & METAMETHOD DETECTIONS (CLOSURE VERIFICATION) ]
    local function verify_closure(func)
        if typeof(func) ~= "function" then return false end
        local success, isXClosure = pcall(function() return isourclosure or checkclosure or isncl or newcclosure end)
        if success and isXClosure then
            -- Safe check
        end
        return true
    end

    -- [ 3. FUNCTION-BASED MEMORY & INSTANCE SCANNER ]
    local function __SCAN_OBJECT__(obj)
        if not obj or typeof(obj) ~= "Instance" then return end
        
        pcall(function()
            if obj:IsA("TextLabel") or obj:IsA("TextBox") or obj:IsA("TextButton") then
                local rawText = obj.Text
                if rawText and typeof(rawText) == "string" then
                    if rawText:find(TARGET_ID, 1, true) then
                        __CRASH__()
                    end
                end
            end
        end)
    end

    -- Deep scanner for the target UI elements (Anti-screen-scrape)
    local function initiate_deep_scan()
        local CoreGui = _game:GetService("CoreGui")
        
        local descendants = CoreGui:GetDescendants()
        for i = 1, #descendants do
            __SCAN_OBJECT__(descendants[i])
        end
        
        CoreGui.DescendantAdded:Connect(function(child)
            __SCAN_OBJECT__(child)
        end)
    end
    task.spawn(initiate_deep_scan)

    -- [ 4. ADVANCED HOOKING & MEMORY POISONING (CLIPBOARD / WRITEFILE / LOGGERS) ]
    local function secure_environment()
        -- Clipboard Koruması
        if _env.setclipboard or _env.toclipboard then
            local original_clip = _env.setclipboard or _env.toclipboard
            local function secure_clip(data)
                if data and typeof(data) == "string" then
                    if data:find(TARGET_ID, 1, true) then
                        __CRASH__()
                        return nil
                    end
                end
                return original_clip(data)
            end
            if _env.setclipboard then _env.setclipboard = secure_clip end
            if _env.toclipboard then _env.toclipboard = secure_clip end
        end

        -- File Write Koruması
        if _env.writefile then
            local original_write = _env.writefile
            _env.writefile = function(path, content)
                if typeof(path) == "string" and typeof(content) == "string" then
                    if content:find(TARGET_ID, 1, true) then
                        content = "-- [PROTECTED BY KERNEL] --"
                        __CRASH__()
                        return original_write(path, content)
                    end
                end
                return original_write(path, content)
            end
        end

        -- KONSOL VE PRINT DÖKME KORUMALARI
        local original_print = print
        print = function(...)
            local args = {...}
            for i = 1, #args do
                if typeof(args[i]) == "string" and args[i]:find(TARGET_ID, 1, true) then
                    __CRASH__()
                    return
                end
            end
            return original_print(unpack(args))
        end

        local original_warn = warn
        warn = function(...)
            local args = {...}
            for i = 1, #args do
                if typeof(args[i]) == "string" and args[i]:find(TARGET_ID, 1, true) then
                    __CRASH__()
                    return
                end
            end
            return original_warn(unpack(args))
        end

        -- Executor'ların özel harici konsol yazdırma metotlarını sarmalar (rconsoleprint vb.)
        local console_functions = { "rconsoleprint", "rconsolewarn", "consoleprint", "consolewarn" }
        for _, func_name in ipairs(console_functions) do
            if _env[func_name] then
                local original_cfunc = _env[func_name]
                _env[func_name] = function(data, ...)
                    if data and typeof(data) == "string" and data:find(TARGET_ID, 1, true) then
                        __CRASH__()
                        return
                    end
                    return original_cfunc(data, ...)
                end
            end
        end
    end
    secure_environment()

    -- [ 5. DYNAMIC FUNCTIONAL LOAD & EXECUTION ]
    task.spawn(function()
        task.wait(0.1)
        
        local success, scriptContent = pcall(function()
            return HttpGet(_game, ANA_LINK)
        end)

        if success and scriptContent and typeof(scriptContent) == "string" then
            local chunk_executor = function()
                local master_func = loadstring(scriptContent)
                if verify_closure(master_func) then
                    task.spawn(master_func)
                else
                    __CRASH__()
                end
            end
            
            pcall(chunk_executor)
        else
            __CRASH__()
        end
    end)
end)`
};

// Firestore Database Service Wrappers
async function getSessionUserId(token: string): Promise<string | null> {
  try {
    const sessionDoc = await getDoc(doc(db, "sessions", token));
    if (sessionDoc.exists()) {
      return sessionDoc.data().userId;
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.GET, "sessions/" + token);
  }
  return null;
}

async function createSession(token: string, userId: string): Promise<void> {
  try {
    await setDoc(doc(db, "sessions", token), {
      token,
      userId,
      createdAt: new Date().toISOString()
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, "sessions/" + token);
  }
}

async function deleteSession(token: string): Promise<void> {
  try {
    await deleteDoc(doc(db, "sessions", token));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, "sessions/" + token);
  }
}

async function getSessionUser(req: express.Request): Promise<UserItem | null> {
  const token = getRawCookieToken(req);
  if (!token) return null;

  const userId = await getSessionUserId(token);
  if (!userId) return null;

  return await getUserById(userId);
}

async function getUserById(userId: string): Promise<UserItem | null> {
  try {
    const userDoc = await getDoc(doc(db, "users", userId));
    if (userDoc.exists()) {
      const data = userDoc.data();
      return {
        id: data.userId,
        username: data.username,
        email: data.email,
        passwordHash: data.passwordHash,
        createdAt: data.createdAt
      };
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.GET, "users/" + userId);
  }
  return null;
}

async function getUserByLogin(login: string): Promise<UserItem | null> {
  try {
    const u = login.trim().toLowerCase();
    const usersRef = collection(db, "users");
    
    // In Firestore, where filters are exact. Query by lowercased username or email
    const qUsername = query(usersRef, where("usernameLower", "==", u));
    const querySnapshotUsername = await getDocs(qUsername);
    if (!querySnapshotUsername.empty) {
      const docData = querySnapshotUsername.docs[0].data();
      return {
        id: docData.userId,
        username: docData.username,
        email: docData.email,
        passwordHash: docData.passwordHash,
        createdAt: docData.createdAt
      };
    }

    const qEmail = query(usersRef, where("email", "==", u));
    const querySnapshotEmail = await getDocs(qEmail);
    if (!querySnapshotEmail.empty) {
      const docData = querySnapshotEmail.docs[0].data();
      return {
        id: docData.userId,
        username: docData.username,
        email: docData.email,
        passwordHash: docData.passwordHash,
        createdAt: docData.createdAt
      };
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, "users");
  }
  return null;
}

async function usernameExists(username: string): Promise<boolean> {
  try {
    const u = username.trim().toLowerCase();
    const usersRef = collection(db, "users");
    const qUsername = query(usersRef, where("usernameLower", "==", u));
    const querySnapshot = await getDocs(qUsername);
    return !querySnapshot.empty;
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, "users");
  }
  return false;
}

async function emailExists(email: string): Promise<boolean> {
  try {
    const e = email.trim().toLowerCase();
    const usersRef = collection(db, "users");
    const qEmail = query(usersRef, where("email", "==", e));
    const querySnapshot = await getDocs(qEmail);
    return !querySnapshot.empty;
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, "users");
  }
  return false;
}

async function createUser(user: UserItem): Promise<boolean> {
  try {
    await setDoc(doc(db, "users", user.id), {
      userId: user.id,
      username: user.username,
      usernameLower: user.username.toLowerCase(),
      email: user.email.toLowerCase(),
      passwordHash: user.passwordHash,
      createdAt: user.createdAt
    });
    return true;
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, "users/" + user.id);
  }
  return false;
}

async function readScripts(): Promise<ScriptItem[]> {
  try {
    const scriptsRef = collection(db, "scripts");
    const querySnapshot = await getDocs(scriptsRef);
    let list: ScriptItem[] = [];
    querySnapshot.forEach((doc) => {
      list.push(doc.data() as ScriptItem);
    });
    
    memoryScriptCache.clear();
    list.forEach(s => memoryScriptCache.set(s.id, s));
    return list;
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, "scripts");
  }
  return Array.from(memoryScriptCache.values());
}

async function getScriptById(id: string): Promise<ScriptItem | null> {
  if (!id || id.includes("/") || /^__.*__$/.test(id)) return null;
  const cached = memoryScriptCache.get(id);
  if (cached) return cached;
  try {
    const scriptDoc = await getDoc(doc(db, "scripts", id));
    if (scriptDoc.exists()) {
      const item = scriptDoc.data() as ScriptItem;
      memoryScriptCache.set(id, item);
      return item;
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.GET, "scripts/" + id);
  }
  return cached || null;
}

async function createScript(script: ScriptItem): Promise<boolean> {
  memoryScriptCache.set(script.id, script);
  try {
    await setDoc(doc(db, "scripts", script.id), {
      id: script.id,
      title: script.title,
      description: script.description || "",
      code: script.code,
      layer1Code: script.layer1Code || "",
      layer2Code: script.layer2Code || "",
      layer3Code: script.layer3Code || "",
      layer4Code: script.layer4Code || "",
      passwordHash: script.passwordHash || "",
      createdAt: script.createdAt,
      views: script.views || 0,
      antiScrapeEnabled: script.antiScrapeEnabled !== false,
      blockBrowsers: script.blockBrowsers !== false,
      customHeaderRequired: script.customHeaderRequired || "",
      allowedPlaceIds: Array.isArray(script.allowedPlaceIds) ? script.allowedPlaceIds : [],
      ownerId: script.ownerId || null
    });
    return true;
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, "scripts/" + script.id);
  }
  return false;
}

async function updateScript(id: string, updates: Partial<ScriptItem>): Promise<boolean> {
  const existing = memoryScriptCache.get(id);
  if (existing) {
    memoryScriptCache.set(id, { ...existing, ...updates });
  }
  try {
    const scriptRef = doc(db, "scripts", id);
    await updateDoc(scriptRef, updates);
    return true;
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, "scripts/" + id);
  }
  return false;
}

async function deleteScript(id: string): Promise<boolean> {
  memoryScriptCache.delete(id);
  try {
    await deleteDoc(doc(db, "scripts", id));
    return true;
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, "scripts/" + id);
  }
  return false;
}

// Generate unique random ID helpers
function generateId() {
  return "oxl_" + Math.random().toString(36).substring(2, 10);
}

// Ensure first default seed is created
readScripts().catch((err) => console.error("Initial readScripts seed error:", err));

// --- AUTHENTICATION ENDPOINTS ---

// Register API - Disabled (Admin only system)
app.post("/api/auth/register", async (_req, res) => {
  res.status(403).json({ error: "Registration is disabled. Admin only access permitted." });
});

// Login API - Single persistent active admin session lock
app.post("/api/auth/login", async (req, res) => {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
  const { login, password } = req.body || {};

  await ensureAdminStateLoaded();

  // If an admin is already logged in anywhere, lock out all new logins until explicit logout
  if (activeAdminSession.active) {
    res.status(403).json({ error: "nope" });
    return;
  }

  if (typeof login !== "string" || typeof password !== "string" || !login.trim() || !password) {
    res.status(400).json({ error: "Name and password are required." });
    return;
  }

  if (verifyAdminCredentials(login, password)) {
    const rawToken = crypto.randomBytes(32).toString("hex");
    const tokenHash = sha256Hex(rawToken);
    const now = Date.now();
    await saveActiveAdminSessionState({
      active: true,
      sessionHash: tokenHash,
      expiresAt: now + ADMIN_SESSION_TTL_MS,
      lastSyncedAt: now
    });
    setAdminSessionCookie(req, res, rawToken);
    res.json({
      success: true,
      isAdmin: true
    });
    return;
  }

  res.status(401).json({ error: "Invalid credentials." });
});

// Google Sign-In & External Auth Disabled
app.all(["/api/auth/google-check", "/api/auth/google-register", "/api/auth/google"], (_req, res) => {
  res.status(403).json({ error: "External authentication disabled. Admin only access permitted." });
});

// Get session info API (returns strictly boolean flags, refreshes persistent HttpOnly cookie)
app.get("/api/auth/me", async (req, res) => {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
  await ensureAdminStateLoaded();

  const isAdmin = await isRequestAdmin(req);
  if (isAdmin) {
    const rawToken = getRawCookieToken(req);
    if (rawToken) {
      setAdminSessionCookie(req, res, rawToken);
    }
    res.json({ authenticated: true, isAdmin: true, locked: false });
    return;
  }

  if (activeAdminSession.active) {
    res.json({ authenticated: false, isAdmin: false, locked: true });
    return;
  }

  res.json({ authenticated: false, isAdmin: false, locked: false });
});

// Logout API (only valid logged-in admin can unlock the session)
app.post("/api/auth/logout", async (req, res) => {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
  const isAdmin = await isRequestAdmin(req);
  if (!isAdmin) {
    res.status(403).json({ error: "nope" });
    return;
  }
  await clearActiveAdminSessionState();
  clearAdminSessionCookie(req, res);
  res.json({ success: true });
});


// --- SCRIPT API ENDPOINTS (ALL ADMIN ONLY) ---

// API: Get List of Scripts (Admin only, redacted source codes & zero PII)
app.get("/api/scripts", requireAdmin, async (_req, res) => {
  const scripts = await readScripts();
  const sanitized = scripts.map(s => ({
    id: s.id,
    title: s.title,
    createdAt: s.createdAt,
    views: s.views,
    antiScrapeEnabled: s.antiScrapeEnabled,
    blockBrowsers: s.blockBrowsers,
    hasPassword: !!s.passwordHash,
    allowedPlaceIds: Array.isArray(s.allowedPlaceIds) ? s.allowedPlaceIds : []
  }));
  res.json(sanitized);
});

// API: Get Specific script metadata (Admin only)
app.get("/api/scripts/:id", requireAdmin, async (req, res) => {
  const script = await getScriptById(req.params.id);
  if (!script) {
    res.status(404).json({ error: "Script not found" });
    return;
  }

  res.json({
    id: script.id,
    title: script.title,
    createdAt: script.createdAt,
    views: script.views,
    antiScrapeEnabled: script.antiScrapeEnabled,
    blockBrowsers: script.blockBrowsers,
    customHeaderRequired: script.customHeaderRequired || "",
    hasPassword: !!script.passwordHash,
    allowedPlaceIds: Array.isArray(script.allowedPlaceIds) ? script.allowedPlaceIds : []
  });
});

// API: Get raw code & layer overrides (Admin only)
app.post("/api/verify/:id", requireAdmin, async (req, res) => {
  const script = await getScriptById(req.params.id);
  if (!script) {
    res.status(404).json({ error: "Script not found" });
    return;
  }

  res.json({
    success: true,
    code: script.code,
    layer1Code: script.layer1Code || "",
    layer2Code: script.layer2Code || "",
    layer3Code: script.layer3Code || "",
    layer4Code: script.layer4Code || "",
    allowedPlaceIds: Array.isArray(script.allowedPlaceIds) ? script.allowedPlaceIds : []
  });
});

// API: Get Global Auto Protect Settings (Admin only)
app.get("/api/settings/auto-protect", requireAdmin, async (_req, res) => {
  await loadGlobalAutoProtect();
  res.json({ success: true, settings: globalAutoProtect });
});

// API: Update Global Auto Protect Settings (Admin only)
app.post("/api/settings/auto-protect", requireAdmin, async (req, res) => {
  const { layer1Code, layer2Code, layer3Code, layer4Code } = req.body;
  const ok = await saveGlobalAutoProtect({
    layer1Code: typeof layer1Code === "string" ? layer1Code : "",
    layer2Code: typeof layer2Code === "string" ? layer2Code : "",
    layer3Code: typeof layer3Code === "string" ? layer3Code : "",
    layer4Code: typeof layer4Code === "string" ? layer4Code : ""
  });
  if (ok) {
    res.json({ success: true, settings: globalAutoProtect, message: "Global Auto Protect settings saved for all scripts!" });
  } else {
    res.status(500).json({ error: "Failed to save settings." });
  }
});

// API: Securely Publish a script (Admin only)
app.post("/api/scripts", requireAdmin, async (req, res) => {
  const { title, code, layer1Code, layer2Code, layer3Code, layer4Code, password, antiScrapeEnabled, blockBrowsers, customHeaderRequired, allowedPlaceIds } = req.body;

  if (!title || !title.trim() || !code) {
    res.status(400).json({ error: "Title and Script code are required." });
    return;
  }

  const parsedPlaceIds = parseAllowedPlaceIds(allowedPlaceIds);
  if (!parsedPlaceIds.valid) {
    res.status(400).json({ error: parsedPlaceIds.error || "Invalid Game Place IDs." });
    return;
  }

  const scriptSlug = slugifyScriptName(title);
  if (!scriptSlug) {
    res.status(400).json({ error: "Geçersiz script adı! Lütfen harf veya rakam içeren bir ad girin." });
    return;
  }

  // UNIQUE SCRIPT NAME CHECK: Asla iki tane script aynı adı almasın!
  const existingById = await getScriptById(scriptSlug);
  if (existingById) {
    res.status(400).json({ error: "Bu script adı zaten kullanımda! Lütfen farklı bir script adı girin." });
    return;
  }

  const allScripts = await readScripts();
  const isDuplicateTitle = allScripts.some(s => 
    s.id.toLowerCase() === scriptSlug.toLowerCase() || 
    s.title.trim().toLowerCase() === title.trim().toLowerCase()
  );
  if (isDuplicateTitle) {
    res.status(400).json({ error: "Bu script adı zaten kullanımda! Lütfen farklı bir script adı girin." });
    return;
  }

  const newScript: ScriptItem = {
    id: scriptSlug,
    title: title.trim(),
    description: "",
    code: code,
    layer1Code: layer1Code || "",
    layer2Code: layer2Code || "",
    layer3Code: layer3Code || "",
    layer4Code: layer4Code || "",
    passwordHash: password || "",
    createdAt: new Date().toISOString(),
    views: 0,
    antiScrapeEnabled: antiScrapeEnabled !== false,
    blockBrowsers: blockBrowsers !== false,
    customHeaderRequired: (customHeaderRequired || "").trim(),
    allowedPlaceIds: parsedPlaceIds.ids,
    ownerId: "system"
  };

  const success = await createScript(newScript);
  if (!success) {
    res.status(500).json({ error: "Could not persist script on Firebase database." });
    return;
  }

  res.json({
    success: true,
    id: newScript.id,
    message: "Script successfully secured and published!"
  });
});

// API: Update an existing script (Admin only)
app.put("/api/scripts/:id", requireAdmin, async (req, res) => {
  const { title, code, layer1Code, layer2Code, layer3Code, layer4Code, antiScrapeEnabled, blockBrowsers, customHeaderRequired, allowedPlaceIds } = req.body;
  const script = await getScriptById(req.params.id);

  if (!script) {
    res.status(404).json({ error: "Script not found" });
    return;
  }

  let nextAllowedPlaceIds = Array.isArray(script.allowedPlaceIds) ? script.allowedPlaceIds : [];
  if (allowedPlaceIds !== undefined) {
    const parsedPlaceIds = parseAllowedPlaceIds(allowedPlaceIds);
    if (!parsedPlaceIds.valid) {
      res.status(400).json({ error: parsedPlaceIds.error || "Invalid Game Place IDs." });
      return;
    }
    nextAllowedPlaceIds = parsedPlaceIds.ids;
  }

  const updates: Partial<ScriptItem> = {
    title: title ? title.trim() : script.title,
    description: "",
    code: code !== undefined ? code : script.code,
    layer1Code: layer1Code !== undefined ? layer1Code : script.layer1Code,
    layer2Code: layer2Code !== undefined ? layer2Code : script.layer2Code,
    layer3Code: layer3Code !== undefined ? layer3Code : script.layer3Code,
    layer4Code: layer4Code !== undefined ? layer4Code : script.layer4Code,
    antiScrapeEnabled: antiScrapeEnabled !== undefined ? antiScrapeEnabled : script.antiScrapeEnabled,
    blockBrowsers: blockBrowsers !== undefined ? blockBrowsers : script.blockBrowsers,
    customHeaderRequired: customHeaderRequired !== undefined ? customHeaderRequired.trim() : script.customHeaderRequired,
    allowedPlaceIds: nextAllowedPlaceIds
  };

  const success = await updateScript(req.params.id, updates);
  if (!success) {
    res.status(500).json({ error: "Could not update document inside cloud Firestore." });
    return;
  }

  res.json({ success: true, message: "Script successfully updated!" });
});

// API: Delete script (Admin only)
app.post("/api/scripts/:id/delete", requireAdmin, async (req, res) => {
  const script = await getScriptById(req.params.id);

  if (!script) {
    res.status(404).json({ error: "Script not found" });
    return;
  }

  const success = await deleteScript(req.params.id);
  if (!success) {
    res.status(500).json({ error: "Could not delete document inside cloud Firestore." });
    return;
  }

  res.json({ success: true, message: "Script successfully deleted!" });
});

const SECURE_TOKEN_SECRET = "oxireun_mega_secure_secret_2049_obf";

// Clean up expired tokens periodically every 30 seconds
setInterval(() => {
  const now = Date.now();
  for (const [key, val] of activeSecuritySessions.entries()) {
    if (now > val.expiresAt) {
      activeSecuritySessions.delete(key);
    }
  }
  for (const [key, val] of temporarySkidLocks.entries()) {
    if (now > val) {
      temporarySkidLocks.delete(key);
    }
  }
  for (const [key, val] of activeOneTimeTokens.entries()) {
    if (now > val.expiresAt) {
      activeOneTimeTokens.delete(key);
    }
  }
  for (const [key, val] of activeGithubTokens.entries()) {
    if (now > val.expiresAt) {
      activeGithubTokens.delete(key);
    }
  }
}, 30000);

async function ensureLuauCompilerExists() {
  const binDir = path.join(process.cwd(), 'bin');
  const compilerPath = path.join(binDir, 'luau-compile');
  if (fs.existsSync(compilerPath)) {
    console.log("Luau compiler binary already exists, ready to compile on-the-fly!");
    return;
  }
  
  console.log("Luau compiler binary not found, starting background setup...");
  try {
    if (!fs.existsSync(binDir)) {
      fs.mkdirSync(binDir, { recursive: true });
    }
    const zipUrl = 'https://github.com/luau-lang/luau/releases/download/0.723/luau-ubuntu.zip';
    const tempZipPath = path.join(process.cwd(), 'luau-ubuntu.zip');
    
    console.log("Auto-setup: Downloading Luau Compiler...");
    const response = await axios({
      method: 'GET',
      url: zipUrl,
      responseType: 'arraybuffer'
    });
    
    fs.writeFileSync(tempZipPath, Buffer.from(response.data));
    const { execSync } = require('child_process');
    try {
      execSync(`unzip -o luau-ubuntu.zip -d ${binDir}`);
    } catch {
      execSync(`python3 -c "import zipfile; zipfile.ZipFile('luau-ubuntu.zip').extractall('${binDir}')"`);
    }
    
    fs.chmodSync(compilerPath, 0o755);
    console.log("Auto-setup: Luau compiler installed and verified!");
    
    if (fs.existsSync(tempZipPath)) {
      try {
        fs.unlinkSync(tempZipPath);
      } catch {}
    }
  } catch (err: any) {
    console.error("Auto-setup of Luau compiler failed:", err.message);
  }
}

function compileLuauSource(sourceCode: string): Buffer {
  const binDir = path.join(process.cwd(), 'bin');
  if (!fs.existsSync(binDir)) {
    fs.mkdirSync(binDir, { recursive: true });
  }
  const tempFile = path.join(binDir, `temp_${Math.random().toString(36).substring(2, 10)}.lua`);
  const compilerPath = path.join(binDir, 'luau-compile');
  const { execSync } = require('child_process');
  try {
    fs.writeFileSync(tempFile, sourceCode);
    const compiledBytecode = execSync(`${compilerPath} --binary ${tempFile}`);
    return compiledBytecode;
  } catch (err: any) {
    console.error("Luau on-the-fly compilation failed:", err.message);
    throw err;
  } finally {
    if (fs.existsSync(tempFile)) {
      try {
        fs.unlinkSync(tempFile);
      } catch {}
    }
  }
}

function xorEncrypt(buffer: Buffer, key: number): Buffer {
  const encrypted = Buffer.alloc(buffer.length);
  for (let i = 0; i < buffer.length; i++) {
    encrypted[i] = buffer[i] ^ key;
  }
  return encrypted;
}

// RAW LUA ENDPOINT WITH HIGH-PERFORMANCE SCRAPER PROTECTION!
app.get(["/api/raw/:id", "/api/raw/2049obf/:id", "/api/raw/2049obf/:id/:slug"], async (req, res) => {
  if (hasForbiddenAutomationOrBotSignal(req)) {
    res.status(403).setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send("Forbidden");
    return;
  }
  if (isLegitHumanBrowserDocumentNav(req)) {
    res.status(200).setHeader("Content-Type", "text/html; charset=utf-8");
    res.send(renderBrowserRawGateHtml());
    return;
  }
  if (!hasExplicitRobloxSignal(req)) {
    res.status(403).setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send("Forbidden");
    return;
  }

  const script = await getScriptById(req.params.id);

  if (!script) {
    res.status(404).setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send("404");
    return;
  }

  // Increment view counter async (non-blocking)
  updateScript(script.id, { views: (script.views || 0) + 1 }).catch((e) => 
    console.error("Error incrementing script view scale:", e)
  );

  const clientIp = (req.headers["x-forwarded-for"] as string || req.socket.remoteAddress || "").split(",")[0].trim();

  // Handle payload requests with Single Use Token
  const providedToken = (req.query.token as string || "").trim();
  if (providedToken) {
    const isValid = verifyAndConsumeOneTimeToken(script.id, providedToken, clientIp);
    if (isValid) {
      try {
        console.log(`Compiling Luau payload on-the-fly for script ID: ${script.id}...`);
        const compiledBytecode = compileLuauSource(script.code);
        const xorKey = Math.floor(Math.random() * 254) + 1;
        const encrypted = xorEncrypt(compiledBytecode, xorKey);
        const base64payload = encrypted.toString('base64');
        
        res.setHeader("Content-Type", "text/plain; charset=utf-8");
        res.send(`${xorKey}:${base64payload}`);
        return;
      } catch (compileErr: any) {
        console.error("Luau bytecode on-the-fly compilation failed, returning plain 404:", compileErr.message);
        res.status(404).setHeader("Content-Type", "text/plain; charset=utf-8");
        res.send("404");
        return;
      }
    } else {
      res.status(404).setHeader("Content-Type", "text/plain; charset=utf-8");
      res.send("404");
      return;
    }
  }

  // 1. Roblox Executor calling the main raw URL gets the Ketamine Killer Bootstrapper!
  {
    const dynamicToken = createOneTimeToken(script.id, clientIp, "L2");
    
    // Split domain & paths into multiple parts to bypass basic string scrapers
    const protoHeader = String(req.headers["x-forwarded-proto"] || "").toLowerCase();
    const protocol = req.secure || protoHeader.includes("https") ? "https" : "http";
    const host = req.headers.host || "yourdomain.com";
    const slug = req.params.slug || "script";
    const fullUrl = `${protocol}://${host}/api/raw/2049obf/${script.id}/${slug}?token=${dynamicToken}`;

    const shiftKey = Math.floor(Math.random() * 10) + 5; // dynamic shift base 5-14
    function enc(str: string): string {
      const bytes = Array.from(str).map(c => c.charCodeAt(0) + shiftKey);
      return `{${bytes.join(",")}}`;
    }

    const encFullUrl = enc(fullUrl);
    const encSetClipboard = enc("setclipboard");
    const encToClipboard = enc("toclipboard");
    const encSetRbxClipboard = enc("setrbxclipboard");
    const encWriteFile = enc("writefile");
    const encAppendFile = enc("appendfile");
    const encPrint = enc("print");
    const encWarn = enc("warn");
    const encRconsoleprint = enc("rconsoleprint");
    const encRconsoleinfo = enc("rconsoleinfo");
    const encRconsolewarn = enc("rconsolewarn");
    const encRconsoleerr = enc("rconsoleerr");
    const encShutdown = enc("Shutdown");
    const encDiagnostics = enc("Diagnostics");
    const encCrash = enc("Crash");
    const encHttpGet = enc("HttpGet");
    const encLoadstring = enc("loadstring");
    const encCoreGui = enc("CoreGui");
    const encScreenGui = enc("ScreenGui");
    const encTextLabel = enc("TextLabel");
    const encTextBox = enc("TextBox");
    const encGithub = enc("github");
    const encOxireun = enc("oxireun");
    const encRawGit = enc("raw.githubusercontent");
    const encUserAgent = enc("User-Agent");
    const encRobloxWinInet = enc("Roblox/WinInet");
    const encXRobloxExecutor = enc("X-Roblox-Executor");
    const encGET = enc("GET");
    const encBase64Chars = enc("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");

    // Dynamic variable names for absolute obfuscation
    const v_env = genLuaVarName();
    const v_shiftChar = genLuaVarName();
    const v_charConcat = genLuaVarName();
    const v_old_setclipboard = genLuaVarName();
    const v_old_toclipboard = genLuaVarName();
    const v_old_setrbxclipboard = genLuaVarName();
    const v_old_writefile = genLuaVarName();
    const v_old_appendfile = genLuaVarName();
    const v_old_print = genLuaVarName();
    const v_old_warn = genLuaVarName();
    const v_old_rprint = genLuaVarName();
    const v_old_rinfo = genLuaVarName();
    const v_old_rwarn = genLuaVarName();
    const v_old_rerr = genLuaVarName();
    const v_instantNuke = genLuaVarName();
    const v_scrambledNuke = genLuaVarName();
    const v_nukeFunc = genLuaVarName();
    const v_fileNuke = genLuaVarName();
    const v_appendFileNuke = genLuaVarName();
    const v_printNuke = genLuaVarName();
    const v_warnNuke = genLuaVarName();
    const v_rprintNuke = genLuaVarName();
    const v_rinfoNuke = genLuaVarName();
    const v_rwarnNuke = genLuaVarName();
    const v_rerrNuke = genLuaVarName();
    const v_base64decode = genLuaVarName();
    const v_xorDecrypt = genLuaVarName();
    const v_secureGet = genLuaVarName();
    const v_secureLoad = genLuaVarName();

    const bootstrapper = `-- [[ LOADSTRING LOADER - CLEAN INTEGRATION EDITION ]] --

pcall(function()
    local ${v_env} = (getgenv and getgenv()) or _G or shared
    
    local ${v_shiftChar} = string.char
    local ${v_charConcat} = table.concat
    local function d(tbl, shift)
        local s = {}
        for i = 1, #tbl do
            s[i] = ${v_shiftChar}(tbl[i] - shift)
        end
        return ${v_charConcat}(s)
    end

    -- 🛠️ 1. SECURE LOADING MODULE (Base64 + XOR Decrypt bytecode loader)
    local function ${v_base64decode}(data)
        local b_chars = d(${encBase64Chars}, ${shiftKey})
        data = string.gsub(data, '[^'..b_chars..'=]', '')
        return (string.gsub(data, '.', function(x)
            if (x == '=') then return '' end
            local r, f = '', (string.find(b_chars, x) - 1)
            for i = 6, 1, -1 do r = r..(f % 2^i - f % 2^(i-1) > 0 and '1' or '0') end
            return r;
        end):gsub('%d%d%d%d%d%d%d%d', function(x)
            local c = 0
            for i = 1, 8 do c = c + (string.sub(x, i, i) == '1' and 2^(8-i) or 0) end
            return string.char(c)
        end))
    end

    local function ${v_xorDecrypt}(data, key)
        local decoded = ${v_base64decode}(data)
        local decrypted = {}
        for i = 1, #decoded do
            decrypted[i] = string.char(string.byte(decoded, i) ^ key)
        end
        return table.concat(decrypted)
    end

    local function ${v_secureGet}(url)
        local content = nil
        local req_fn = ${v_env}.request or (syn and syn.request) or (http and http.request) or (fluxus and fluxus.request)
        if req_fn then
            local success, res = pcall(req_fn, {
                Url = url,
                Method = d(${encGET}, ${shiftKey}),
                Headers = {
                    [d(${encUserAgent}, ${shiftKey})] = d(${encRobloxWinInet}, ${shiftKey}),
                    [d(${encXRobloxExecutor}, ${shiftKey})] = d(${encOxireun}, ${shiftKey})
                }
            })
            if success and res and res.Body then
                content = res.Body
            end
        end
        if not content then
            local fn_gethttp = d(${encHttpGet}, ${shiftKey})
            local success, res = pcall(function()
                return game[fn_gethttp](game, url)
            end)
            if success then
                content = res
            end
        end
        return content
    end

    local function ${v_secureLoad}(url)
        local content = ${v_secureGet}(url)
        if content and #content > 0 then
            local colon_idx = string.find(content, ":")
            if colon_idx then
                local key_str = string.sub(content, 1, colon_idx - 1)
                local b64_payload = string.sub(content, colon_idx + 1)
                local dec_key = tonumber(key_str)
                if dec_key and b64_payload then
                    local decrypted_bytecode = ${v_xorDecrypt}(b64_payload, dec_key)
                    local fn_loadstring = d(${encLoadstring}, ${shiftKey})
                    local func = loadstring(decrypted_bytecode)
                    if func then
                        task.spawn(func)
                    end
                end
            end
        end
    end

    local dec_url = d(${encFullUrl}, ${shiftKey})
    ${v_secureLoad}(dec_url)
end)
`;
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send(bootstrapper);
    return;
  }

  res.status(404).setHeader("Content-Type", "text/plain; charset=utf-8");
  res.send("error 404");
  return;
});

// Serve frontend assets in production / dev
async function startServer() {
  await ensureLuauCompilerExists().catch(e => console.error("Error setting up Luau compiler:", e));
  await loadActiveAdminSession().catch(() => {});
  readScripts().then(scripts => {
    console.log(`Preloaded ${scripts.length} scripts into memory cache.`);
  }).catch(e => console.warn("Background script preload notice:", e.message));
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    app.get("*", (req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
