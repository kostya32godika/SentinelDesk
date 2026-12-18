import { createHmac } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import type { ErrorRequestHandler, Request, RequestHandler, Response } from "express";
import { ipKeyGenerator } from "express-rate-limit";
import type { PrismaClient } from "@prisma/client";
import type { Config } from "./config.js";
import { HttpError, notFound } from "./http.js";
import { technicalLog } from "./technical-log.js";

const minute = 60_000;
const failureWindow = 5 * minute;
const subjectFailures = 12;
const sourceFailures = 24;
const passwordPairUnderPressure = 3;
const guestSessions = 48;

type Access = "public" | "authenticated" | "admin";
const rules: [Access, string, string, number][] = [
  ["public", "GET", "/session", 140],
  ["public", "GET", "/public/services", 60],
  ["public", "POST", "/public/requests", 5],
  ["admin", "GET", "/admin/guest-requests", 120],
  ["admin", "GET", "/admin/guest-requests/:id", 120],
  ["admin", "PATCH", "/admin/guest-requests/:id", 60],
  ["public", "POST", "/register/start", 48],
  ["public", "POST", "/register/finish", 48],
  ["public", "POST", "/login/password", 48],
  ["public", "POST", "/login/factor", 48],
  ["public", "POST", "/v2/register/start", 48],
  ["public", "POST", "/v2/register/finish", 48],
  ["public", "POST", "/v2/login/password", 48],
  ["public", "POST", "/v2/login/factor", 48],
  ["public", "POST", "/logout", 120],
  ["authenticated", "POST", "/security/reauth", 48],
  ["authenticated", "POST", "/security/password", 12],
  ["authenticated", "GET", "/security/sessions", 120],
  ["authenticated", "POST", "/security/sessions/revoke", 60],
  ["authenticated", "POST", "/security/recovery-codes", 48],
  ["authenticated", "POST", "/security/factor/start", 48],
  ["authenticated", "POST", "/security/recovery/start", 48],
  ["authenticated", "POST", "/security/factor/finish", 48],
  ["authenticated", "GET", "/services", 180],
  ["authenticated", "GET", "/tickets", 180],
  ["authenticated", "POST", "/tickets", 60],
  ["authenticated", "GET", "/tickets/:id", 180],
  ["authenticated", "POST", "/tickets/:id/comments", 80],
  ["admin", "GET", "/admin/tickets", 180],
  ["admin", "PATCH", "/admin/tickets/:id", 100],
  ["admin", "GET", "/admin/users", 180],
  ["admin", "PATCH", "/admin/users/:id", 60],
  ["admin", "PATCH", "/v2/admin/users/:id/role", 60],
  ["admin", "GET", "/admin/services", 180],
  ["admin", "POST", "/admin/services", 60],
  ["admin", "PATCH", "/admin/services/:id", 60],
  ["admin", "GET", "/admin/audit", 180],
];
const routeRules = rules.map(([access, method, path, sourceLimit]) => ({
  access, id: method + " " + path, method, path: new RegExp("^" + path.replace(":id", "[^/]+") + "/?$", "i"), sourceLimit,
}));
type RouteRule = (typeof routeRules)[number];
const queriedRoutes = new Set(["GET /public/services", "GET /services", "GET /tickets", "GET /tickets/:id", "GET /admin/tickets", "GET /admin/users", "GET /admin/services", "GET /admin/audit", "GET /admin/guest-requests"]);
type Bucket = { key: string; hits: number; waitMs: number };
const address = (req: Request) => ipKeyGenerator(req.ip ?? req.socket.remoteAddress ?? "127.0.0.1");

export function setupLimits(db: PrismaClient, config: Config) {
  function key(scope: string, value: string) {
    return createHmac("sha256", config.SESSION_SECRET).update("rate:v1:" + scope + ":" + value).digest("hex");
  }

  async function increment(keys: string[], window: number) {
    return db.$queryRaw<Bucket[]>`
      INSERT INTO "RateBucket" ("key", "hits", "resetAt")
      SELECT value, 1, statement_timestamp() + ${window} * INTERVAL '1 millisecond'
      FROM unnest(${keys}::text[]) AS input(value) ORDER BY value
      ON CONFLICT ("key") DO UPDATE SET
        "hits" = CASE WHEN "RateBucket"."resetAt" <= statement_timestamp() THEN 1 ELSE "RateBucket"."hits" + 1 END,
        "resetAt" = CASE WHEN "RateBucket"."resetAt" <= statement_timestamp() THEN EXCLUDED."resetAt" ELSE "RateBucket"."resetAt" END
      RETURNING "key", "hits", GREATEST(0, CEIL(EXTRACT(EPOCH FROM ("resetAt" - statement_timestamp())) * 1000))::int AS "waitMs"`;
  }

  function limited(res: Response, waitMs: number) {
    res.set("Retry-After", String(Math.max(1, Math.ceil(waitMs / 1000))));
    technicalLog("RATE_LIMIT", res.locals.requestId);
    return new HttpError(429, "RATE_LIMIT", "Слишком много попыток. Повторите позже.");
  }

  async function charge(scope: string, value: string, limit: number, res: Response) {
    const [bucket] = await increment([key(scope, value)], minute);
    if (bucket.hits > limit) throw limited(res, bucket.waitMs);
  }

  const edge: RequestHandler = async (req, res, next) => {
    const method = req.method === "HEAD" ? "GET" : req.method;
    const route = routeRules.find((candidate) => candidate.method === method && candidate.path.test(req.path));
    if (!route) throw notFound();
    res.locals.routePolicy = route;
    await charge("route:" + route.id, address(req), route.sourceLimit, res);
    if (!queriedRoutes.has(route.id) && Object.keys(req.query).length) {
      throw new HttpError(400, "VALIDATION", "Проверьте параметры запроса.");
    }
    next();
  };

  const subject: RequestHandler = async (req, res, next) => {
    const route = res.locals.routePolicy as RouteRule;
    if (route.access !== "public" && req.session.auth) {
      await charge("actor:" + route.id, req.session.auth.userId, Math.max(12, Math.floor(route.sourceLimit / 2)), res);
    }
    next();
  };

  async function guest(req: Request, res: Response) {
    if (!req.session.csrfToken) await charge("guest-session", address(req), guestSessions, res);
  }

  function auth(scope: "password" | "factor" | "registration", principal: (req: Request, res: Response) => string | undefined) {
    const before: RequestHandler = async (req, res, next) => {
      const account = principal(req, res);
      const source = key(scope + "-source", address(req));
      const subject = account === undefined ? undefined : key(scope + "-subject", account);
      const pair = scope === "password" && subject ? key("password-pair", source + ":" + subject) : undefined;
      const keys = [source, subject, pair].filter((value): value is string => value !== undefined);
      res.locals.authSubject = account;
      // Reserve the attempt before password or TOTP verification. This statement
      // commits on its own, so a rolled-back MFA transaction cannot erase it, and
      // the conditional upsert in increment() is atomic for concurrent requests.
      const buckets = await increment(keys, failureWindow);
      // An unverified email may slow other sources, but cannot lock them all out.
      // A verified MFA subject and registration retain their hard limits.
      const pressure = pair !== undefined && buckets.some(b => b.key === subject && b.hits > subjectFailures);
      const quota = (bucket: Bucket) => {
        if (bucket.key === source) return sourceFailures;
        if (pressure && bucket.key === pair) return passwordPairUnderPressure;
        return subjectFailures;
      };
      const blocked = buckets.filter(b => !(pair && b.key === subject) && b.hits > quota(b));
      if (blocked.length) throw limited(res, Math.max(...blocked.map((bucket) => bucket.waitMs)));
      const hits = Math.max(...buckets.map((bucket) => bucket.hits));
      if (hits > 3) await delay(20 * 2 ** Math.min(pair ? 6 : 3, hits - 4));
      const threshold = buckets.some((bucket) => bucket.hits === quota(bucket));
      res.locals.authThresholdReached = threshold;
      if (scope === "password") res.locals.passwordThreshold = threshold;
      next();
    };

    const after: ErrorRequestHandler = (error, _req, res, next) => {
      if (error instanceof HttpError && error.code === "INVALID_AUTH" && res.locals.authThresholdReached === true) {
        res.locals.authThreshold = res.locals.invalidPassword !== false;
      }
      next(error);
    };
    return { before, after };
  }

  const cleanup = setInterval(() => {
    void db.$executeRaw`
      DELETE FROM "RateBucket" WHERE "key" IN (
        SELECT "key" FROM "RateBucket" WHERE "resetAt" < statement_timestamp()
        ORDER BY "resetAt" LIMIT 1000 FOR UPDATE SKIP LOCKED
      )`.catch(() => technicalLog("RATE_RETENTION"));
  }, minute);
  cleanup.unref();

  async function observe(scope: string, threshold: number) {
    const [bucket] = await increment([key("alert", scope)], minute);
    return bucket.hits === threshold;
  }

  // Count successful starts too, across sessions and API processes, before Argon2id.
  async function signup(req: Request, res: Response, email: string) {
    const source = key("signup-ip", address(req));
    const buckets = await increment([source, key("signup-email", email)], failureWindow);
    const blocked = buckets.filter((bucket) => bucket.hits > (bucket.key === source ? 5 : 3));
    if (blocked.length) throw limited(res, Math.max(...blocked.map((bucket) => bucket.waitMs)));
    await charge("signup-global", "all", 60, res);
  }

  return { edge, subject, guest, auth, observe, signup,
    intake: (res: Response) => charge("public-intake", "all", 60, res),
    account: (email: string) => key("account", email), close: () => clearInterval(cleanup) };
}

export type Limits = ReturnType<typeof setupLimits>;
