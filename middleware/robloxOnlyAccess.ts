import type { Request, Response, NextFunction } from "express";
import { timingSafeEqual } from "node:crypto";

const MIN_SECRET_LENGTH = 32;

function getExpectedSecretBuffer(): Buffer | null {
  const secret = process.env.ROBLOX_SOURCE_SECRET;
  if (!secret || secret.length < MIN_SECRET_LENGTH) {
    return null;
  }
  return Buffer.from(secret, "utf8");
}

if (!getExpectedSecretBuffer()) {
  console.warn(
    "[robloxOnlyAccess] ROBLOX_SOURCE_SECRET is missing or shorter than 32 characters; protected source endpoints will return 403 Forbidden."
  );
}

export function robloxOnlyAccess(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  const expectedSecret = getExpectedSecretBuffer();
  if (!expectedSecret) {
    res.status(403).type("text/plain").send("Forbidden");
    return;
  }

  const apiKey = req.get("x-api-key");
  if (!apiKey) {
    res.status(403).type("text/plain").send("Forbidden");
    return;
  }

  const receivedSecret = Buffer.from(apiKey, "utf8");
  if (receivedSecret.length !== expectedSecret.length) {
    res.status(403).type("text/plain").send("Forbidden");
    return;
  }

  if (!timingSafeEqual(receivedSecret, expectedSecret)) {
    res.status(403).type("text/plain").send("Forbidden");
    return;
  }

  next();
}
