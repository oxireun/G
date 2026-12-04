import { timingSafeEqual } from "node:crypto";
import type { NextFunction, Request, Response } from "express";

const BROWSER_ONLY_HEADERS = [
  "sec-fetch-mode",
  "sec-fetch-dest",
  "sec-fetch-site",
  "sec-fetch-user",
  "sec-ch-ua",
  "sec-ch-ua-mobile",
  "sec-ch-ua-platform",
  "origin",
  "referer",
  "upgrade-insecure-requests"
] as const;

if (!process.env.ROBLOX_SERVER_SECRET) {
  console.warn("[robloxOnly] ROBLOX_SERVER_SECRET is not set; protected download endpoints will return 403 Forbidden.");
}

function hasBrowserNavigationSignals(req: Request): boolean {
  for (const headerName of BROWSER_ONLY_HEADERS) {
    const value = req.get(headerName);
    if (value !== undefined && value.trim() !== "") {
      return true;
    }
  }

  const accept = (req.get("accept") || "").toLowerCase();
  if (accept.includes("text/html") || accept.includes("application/xhtml+xml")) {
    return true;
  }

  return false;
}

export function robloxOnly(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  const robloxSecret = process.env.ROBLOX_SERVER_SECRET;
  if (!robloxSecret) {
    res.status(403).type("text/plain; charset=utf-8").send("Forbidden");
    return;
  }

  if (hasBrowserNavigationSignals(req)) {
    res.status(403).type("text/plain; charset=utf-8").send("Forbidden");
    return;
  }

  const rawKey = req.get("x-source-locker-key") || "";
  if (!rawKey) {
    res.status(403).type("text/plain; charset=utf-8").send("Forbidden");
    return;
  }

  const received = Buffer.from(rawKey, "utf8");
  const expected = Buffer.from(robloxSecret, "utf8");

  if (
    received.length !== expected.length ||
    !timingSafeEqual(received, expected)
  ) {
    res.status(403).type("text/plain; charset=utf-8").send("Forbidden");
    return;
  }

  next();
}
