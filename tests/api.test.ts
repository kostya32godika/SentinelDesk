import { promoteAdmin } from "../backend/src/promote-admin.js";
import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import type { Request, Response } from "express";
import { setupLimits } from "../backend/src/limits.js";
import { brotliCompressSync, gzipSync } from "node:zlib";
import { afterAll, beforeAll, describe, expect, test, vi } from "vitest";
import argon2 from "argon2";
import supertest from "supertest";
import { ipKeyGenerator } from "express-rate-limit";
import { Secret, TOTP } from "otpauth";
import { createApp } from "../backend/src/app.js";
import { readConfig } from "../backend/src/config.js";
import { prepareInvitation, saveInvitation } from "../backend/src/invitations.js";
import { connectDatabase } from "../backend/src/db.js";
import { hashPassword, makeRecovery } from "../backend/src/security.js";
import { createTotpVault } from "../backend/src/totp-vault.js";

const dbUrl = process.env.TEST_DATABASE_URL;
if (!dbUrl || new URL(dbUrl).pathname !== "/sentineldesk_test") throw new Error("TEST_DATABASE_URL must point to sentineldesk_test");
const migrationUrl = process.env.TEST_MIGRATION_DATABASE_URL;
if (!migrationUrl || new URL(migrationUrl).pathname !== "/sentineldesk_test") throw new Error("Provide the migration URL for sentineldesk_test.");
const operator = connectDatabase(migrationUrl, 4);
const origin = "https://localhost:8443";
const password = randomUUID();
const serviceId = "5510340f-bf08-49fb-9d69-b4730783ade6";
const key = randomBytes(32).toString("hex");
const config = readConfig({
  DATABASE_URL: dbUrl, PUBLIC_ORIGIN: origin, TOTP_KEY: key, SESSION_SECRET: randomBytes(40).toString("hex"),
});
async function inviteFor(address: string) {
  const secret = prepareInvitation(address);
  await saveInvitation(operator, secret.record);
  return secret.code;
}

const application = createApp(config);
const vault = createTotpVault(config);
const db = application.db;
const request = supertest(application.app);
const email = () => randomUUID() + "@test.invalid";
const token = (secret: string, timestamp = Date.now()) => new TOTP({ secret: Secret.fromBase32(secret) }).generate({ timestamp });
let digest: string;
let clientSequence = 0;

beforeAll(async () => { digest = await hashPassword(password); });
afterAll(async () => { await Promise.all([application.close(), operator.$disconnect()]); });

class Client {
  cookie = "";
  csrf = "";
  address = "198.51.100." + (++clientSequence);
  async send(method: "get" | "post" | "patch", endpoint: string, body?: unknown, options: { origin?: string; csrf?: string } = {}) {
    let task = request[method]("/api" + endpoint).set("X-Forwarded-Proto", "https").set("X-Forwarded-For", this.address);
    if (this.cookie) task = task.set("Cookie", this.cookie);
    if (method !== "get") task = task.set("Origin", options.origin ?? origin)
      .set("X-CSRF-Token", options.csrf ?? this.csrf).send(body ?? {});
    const result = await task;
    const cookies = result.get("Set-Cookie");
    if (cookies?.[0]) this.cookie = cookies[0].split(";")[0];
    if (result.body.csrfToken) this.csrf = result.body.csrfToken;
    return result;
  }
}

async function fixture(role: "USER" | "ADMIN" = "USER") {
  const id = randomUUID();
  const secret = new Secret({ size: 20 }).base32;
  const recovery = makeRecovery(key);
  const row = await operator.user.create({ data: {
    id, name: "API Fixture", email: email(), role, totpCipher: vault.seal(secret, { slot: "account", id }),
    passwordHash: digest, codes: { create: recovery.records },
  }, select: { id: true, email: true } });
  return { ...row, secret, codes: recovery.codes };
}

async function login(account: Awaited<ReturnType<typeof fixture>>, number = 0) {
  const client = new Client();
  await client.send("get", "/session");
  expect((await client.send("post", "/v2/login/password", { email: account.email, password })).status).toBe(200);
  expect((await client.send("post", "/v2/login/factor", { method: "recovery", code: account.codes[number] })).status).toBe(200);
  return client;
}

function create(client: Client, subject: string, service = serviceId) {
  return client.send("post", "/tickets", { subject, description: "Демонстрационное описание.", serviceId: service });
}

test("OpenAPI перечисляет все зарегистрированные методы Express", () => {
  const specification = JSON.parse(readFileSync(new URL("../openapi.json", import.meta.url), "utf8"));
  const documented = Object.entries(specification.paths).flatMap(([path, operations]) =>
    Object.keys(operations as object).map((method) => method + " " + path));
  const stack = application.app.router.stack;
  const layers = stack.flatMap((layer): typeof stack =>
    "stack" in layer.handle && Array.isArray(layer.handle.stack) ? layer.handle.stack : [layer]);
  const registered = layers.flatMap(({ route }) => route ? [route.path].flat().flatMap((path: string) =>
    route.stack.slice(0, 1).map(({ method }) => method + " " +
      path.replace(/^\/api\//, "/").replace(/:([a-zA-Z]+)/g, "{$1}"))) : []);
  expect(documented.sort()).toEqual(registered.sort());
});

test("OpenAPI отражает границы страниц, обязательные заголовки и политику Origin", async () => {
  const { paths } = JSON.parse(readFileSync(new URL("../openapi.json", import.meta.url), "utf8"));
  const member = await login(await fixture("ADMIN"));
  for (const endpoint of ["/tickets?page=0", "/admin/users?pageSize=0", "/tickets/" + randomUUID() + "?commentsPage=0"]) {
    expect((await member.send("get", endpoint)).status).toBe(400);
  }
  const denied = await request.get("/api/public/services").set("Origin", "https://other.invalid");
  expect(denied.status).toBe(403);
  expect(denied.body.error.code).toBe("ORIGIN");

  for (const endpoint of ["/v2/register/start", "/v2/register/finish", "/v2/login/factor"]) {
    const example = paths[endpoint].post.responses["401"].content["application/json"].example;
    expect(example.error.code).toBe("INVALID_AUTH");
  }
  expect(paths["/public/requests"].post.responses["409"].description).toContain("SERVICE_UNAVAILABLE");
  expect(paths["/tickets"].post.responses["409"].description).toContain("OPEN_QUOTA");
  for (const endpoint of ["/v2/register/start", "/security/password"]) {
    expect(paths[endpoint].post.responses["400"].description).toContain("PASSWORD_POLICY");
  }
  const ids = new Set<string>();
  for (const path of Object.keys(paths)) {
    for (const method of Object.keys(paths[path])) {
      const op = paths[path][method];
      expect(op.operationId).toMatch(/^[a-z][a-zA-Z0-9]+$/);
      expect(ids.has(op.operationId)).toBe(false);
      ids.add(op.operationId);
      if (path === "/ready") {
        expect(op.security).toEqual([{ ServiceCertificate: [] }]);
        expect(op.responses["404"]).toBeDefined();
        continue;
      }
      expect(op.responses["403"]).toBeDefined();
      expect(op.responses["503"]).toBeDefined();
      const fields = op.responses["200"]?.content["application/json"].schema.properties;
      if (fields?.page) {
        expect(fields.page).toMatchObject({ minimum: 1, maximum: 10000 });
        expect(fields.pageSize).toMatchObject({ minimum: 1, maximum: 50 });
      }
      if (method !== "get") {
        expect(op.security).toEqual([{ SessionCookie: [], CsrfToken: [] }]);
        expect(op.parameters).toContainEqual(expect.objectContaining({ name: "Origin", in: "header", required: true }));
      }
      for (const field of op.parameters ?? []) {
        if (["page", "pageSize", "commentsPage"].includes(field.name)) {
          expect(field.schema).toMatchObject({ minimum: 1, maximum: field.name === "pageSize" ? 50 : 10000 });
        }
      }
    }
  }
});

test("OpenAPI помечает устаревшие методы с действительным ответом 410", async () => {
  const { paths } = JSON.parse(readFileSync(new URL("../openapi.json", import.meta.url), "utf8"));
  const client = new Client();
  await client.send("get", "/session");
  for (const path of ["/register/start", "/register/finish", "/login/password", "/login/factor"]) {
    const response = await client.send("post", path, {});
    expect(response.status).toBe(410);
    expect(response.body.error.code).toBe("AUTH_FLOW_UPDATED");
    const op = paths[path].post;
    expect(op.deprecated).toBe(true);
    expect(op.responses["410"]).toBeDefined();
    expect(Object.keys(op.responses).some((status) => status.startsWith("2"))).toBe(false);
  }
});

test("гость отправляет заявку, администратор открывает её и сохраняет статус в PostgreSQL", async () => {
  const guest = new Client();
  await guest.send("get", "/session");
  expect((await guest.send("get", "/public/services?id=" + serviceId)).body.items).toEqual([expect.objectContaining({ id: serviceId })]);
  const payload = { name: "Гость " + randomUUID(), email: email(), description: "Не работает рабочее место.", serviceId };
  expect((await guest.send("post", "/public/requests", payload, { csrf: "" })).status).toBe(403);
  expect((await guest.send("post", "/public/requests", { ...payload, email: "wrong" })).status).toBe(400);
  const created = await guest.send("post", "/public/requests", payload);
  expect(created.status).toBe(201);
  expect(created.body).toEqual({ id: expect.any(String), status: "NEW" });
  const id = created.body.id;
  expect(await db.guestRequest.findUnique({ where: { id } })).toMatchObject({ ...payload, status: "NEW", version: 0 });
  const endpoint = "/admin/guest-requests/" + id;
  const update = { status: "IN_PROGRESS", version: 0 };
  expect((await guest.send("patch", endpoint, update)).status).toBe(401);
  const user = await login(await fixture());
  expect((await user.send("get", endpoint)).status).toBe(403);
  expect((await user.send("patch", endpoint, update)).status).toBe(403);
  const admin = await fixture("ADMIN");
  const staff = await login(admin);
  const listed = await staff.send("get", "/admin/guest-requests?q=" + encodeURIComponent(payload.name));
  expect(listed.body.items).toEqual([expect.objectContaining({ id, status: "NEW" })]);
  expect(listed.body.items[0]).not.toHaveProperty("email");
  const detail = await staff.send("get", endpoint);
  expect(detail.body).toMatchObject({ email: payload.email, description: payload.description });
  const requestIds = [listed.header["x-request-id"], detail.header["x-request-id"]];
  const logged = () => db.securityEvent.findMany({ where: { requestId: { in: requestIds } } });
  await expect.poll(async () => (await logged()).length).toBe(2);
  const records = await logged();
  const subject = createHmac("sha256", config.SESSION_SECRET).update("audit:v1:user:" + admin.id).digest("hex");
  expect(records).toEqual(expect.arrayContaining([
    expect.objectContaining({ requestId: requestIds[0], kind: "ADMIN_GUEST_REQUESTS_READ", result: "SUCCESS", subject, objectId: null }),
    expect.objectContaining({ requestId: requestIds[1], kind: "ADMIN_GUEST_REQUEST_READ", result: "SUCCESS", subject, objectId: id }),
  ]));
  for (const value of [payload.name, payload.email, payload.description]) expect(JSON.stringify(records)).not.toContain(value);
  expect((await staff.send("patch", endpoint, update)).status).toBe(403);
  expect((await staff.send("post", "/security/reauth", { password, method: "recovery", code: admin.codes[1] })).status).toBe(200);
  expect((await staff.send("patch", endpoint, update)).status).toBe(200);
  expect((await staff.send("patch", endpoint, { status: "COMPLETED", version: 1 })).status).toBe(200);
  expect((await staff.send("get", endpoint)).body).toMatchObject({ status: "COMPLETED", version: 2 });
  expect(await db.guestRequest.findUnique({ where: { id } })).toMatchObject({ status: "COMPLETED", version: 2 });
  expect(await db.audit.count({ where: { objectId: id, action: "GUEST_REQUEST_STATUS" } })).toBe(2);
  const second = await guest.send("post", "/public/requests", { ...payload, email: email() });
  expect(second.status).toBe(201);
  expect((await staff.send("patch", "/admin/guest-requests/" + second.body.id, { status: "REJECTED", version: 0 })).status).toBe(200);
  expect(await db.guestRequest.findUnique({ where: { id: second.body.id } })).toMatchObject({ status: "REJECTED", version: 1 });
  const [rights] = await db.$queryRaw<{ email: boolean; status: boolean; delete: boolean }[]>`
    SELECT has_column_privilege(current_user, '"GuestRequest"', 'email', 'UPDATE') AS email,
      has_column_privilege(current_user, '"GuestRequest"', 'status', 'UPDATE') AS status,
      has_table_privilege(current_user, '"GuestRequest"', 'DELETE') AS "delete"`;
  expect(rights).toEqual({ email: false, status: true, delete: false });
});

test("роли PostgreSQL подключаются только в своей среде и получают разные объектные права", async () => {
  const environments = ["sentineldesk", "sentineldesk_demo", "sentineldesk_test"];
  const rights = await db.$queryRaw<{ role: string; database: string; allowed: boolean }[]>`
    SELECT r.rolname AS role, d.datname AS database, has_database_privilege(r.oid, d.oid, 'CONNECT') AS allowed
    FROM pg_roles r CROSS JOIN pg_database d
    WHERE r.rolname = ANY(${environments.flatMap((name) => [name + "_runtime", name + "_owner"])}::text[])
      AND d.datname = ANY(${[...environments, "postgres", "template1"]}::text[])`;
  expect(rights).toHaveLength(30);
  expect(rights.every(({ role, database, allowed }) => allowed === (role === database + "_runtime" || role === database + "_owner"))).toBe(true);
  const [acl] = await db.$queryRaw`
    SELECT current_user::text AS runtime, has_table_privilege('sentineldesk_demo_runtime', '"GuestRequest"', 'SELECT') AS sibling,
      (SELECT bool_or(rolcanlogin) FROM pg_roles WHERE rolname IN ('sentineldesk_app', 'sentineldesk_migrate')) AS legacy_login` as object[];
  expect(acl).toEqual({ runtime: "sentineldesk_test_runtime", sibling: false, legacy_login: false });
});

test("оба каталога ограничивают страницу, сортируют, фильтруют и поддерживают выбор по ID", async () => {
  const prefix = "Catalog " + randomUUID();
  await operator.service.createMany({ data: Array.from({ length: 53 }, (_, index) => ({
    name: prefix + " " + String(index).padStart(2, "0"), description: "Demo", active: index < 52,
  })) });
  const authorized = await login(await fixture());
  for (const [client, endpoint] of [[new Client(), "/public/services"], [authorized, "/services"]] as const) {
    const filter = "?q=" + encodeURIComponent(prefix);
    const first = await client.send("get", endpoint + filter);
    expect(first.body).toMatchObject({ page: 1, pageSize: 20, hasMore: true });
    expect(first.body.items).toHaveLength(20);
    const max = await client.send("get", endpoint + filter + "&pageSize=50");
    const last = await client.send("get", endpoint + filter + "&pageSize=50&page=2");
    expect(max.body.items).toHaveLength(50);
    expect(last.body).toMatchObject({ page: 2, pageSize: 50, hasMore: false });
    expect(last.body.items.map((row: { name: string }) => row.name)).toEqual([prefix + " 50", prefix + " 51"]);
    expect((await client.send("get", endpoint + "?id=" + last.body.items[0].id)).body.items).toEqual([last.body.items[0]]);
    expect((await client.send("get", endpoint + "?pageSize=51")).status).toBe(400);
  }
});

test("гостевой лимит срабатывает на шестой запрос с одного источника", async () => {
  const guest = new Client();
  await guest.send("get", "/session");
  for (let attempt = 0; attempt < 5; attempt++) {
    expect((await guest.send("post", "/public/requests", {})).status).toBe(400);
  }
  const throttled = await guest.send("post", "/public/requests", {});
  expect(throttled.status).toBe(429);
  expect(Number(throttled.headers["retry-after"])).toBeGreaterThan(0);
});

describe("этап 1 · запуск", () => {
  test("роль приложения не имеет прямых прав записи User, DDL или изменения аудита", async () => {
    const [grants] = await db.$queryRaw<Record<string, boolean>[]>`SELECT
      has_table_privilege('public."User"', 'INSERT') AS insert_user,
      has_column_privilege('public."User"', 'role', 'UPDATE') AS update_role,
      has_column_privilege('public."User"', 'active', 'UPDATE') AS update_active,
      has_column_privilege('public."User"', 'passwordHash', 'UPDATE') AS update_password,
      has_column_privilege('public."User"', 'totpCipher', 'UPDATE') AS update_factor,
      has_schema_privilege('public', 'CREATE') AS create_object,
      has_database_privilege(current_database(), 'CREATE') AS create_schema,
      has_table_privilege('public."Audit"', 'UPDATE') AS update_audit,
      has_table_privilege('public."Audit"', 'DELETE') AS delete_audit`;
    expect(Object.values(grants)).toEqual(Array(9).fill(false));
    const [analyst] = await db.$queryRaw<{ aggregate: boolean; user_data: boolean }[]>`SELECT
      has_table_privilege('sentineldesk_analyst', 'desk_priv.ticket_status_totals', 'SELECT') AS aggregate,
      has_table_privilege('sentineldesk_analyst', 'public."User"', 'SELECT') AS user_data`;
    expect(analyst).toEqual({ aggregate: true, user_data: false });
  });
  test("гостевая квота общая для экземпляров, переживает перезапуск и ограничивает записи", async () => {
    const suffix = randomBytes(4).toString("hex");
    const address = "2001:db8:" + suffix.slice(0, 4) + ":" + suffix.slice(4) + "::1";
    const second = createApp(config);
    let restarted: ReturnType<typeof createApp> | undefined;
    const session = (client: typeof request) => client.get("/api/session")
      .set("X-Forwarded-Proto", "https").set("X-Forwarded-For", address);
    try {
      const initial = await db.session.count();
      for (let batch = 0; batch < 6; batch++) {
        const created = await Promise.all(Array.from({ length: 8 }, (_unused, index) =>
          session(index % 2 ? request : supertest(second.app))));
        expect(created.every((result) => result.status === 200 && result.headers["set-cookie"])).toBe(true);
      }
      await second.close();
      restarted = createApp(config);
      const rejected = await session(supertest(restarted.app));
      expect(rejected.status).toBe(429);
      expect(rejected.headers["set-cookie"]).toBeUndefined();
      expect(rejected.headers["retry-after"]).toMatch(/^\d+$/);
      expect(await db.session.count()).toBe(initial + 48);
      const bucket = createHmac("sha256", config.SESSION_SECRET)
        .update("rate:v1:guest-session:" + ipKeyGenerator(address)).digest("hex");
      await db.rateBucket.update({ where: { key: bucket }, data: { resetAt: new Date(0) } });
      expect((await session(supertest(restarted.app))).status).toBe(200);
    } finally {
      if (restarted) await restarted.close();
      else await second.close();
    }
  });

  test("журнал связывает отказы и успешный вход с запросом без исходных секретов", async () => {
    const member = await fixture();
    const client = new Client();
    await client.send("get", "/session");
    const denied = await client.send("post", "/logout", {}, { origin: "https://other.invalid" });
    const csrfDenied = await client.send("post", "/logout", {}, { csrf: "" });
    const failed = await client.send("post", "/v2/login/password", { email: member.email, password: "A distinct invalid password" });
    const passwordStep = await client.send("post", "/v2/login/password", { email: member.email, password });
    const ok = await client.send("post", "/v2/login/factor", { method: "recovery", code: member.codes[0] });
    expect(ok.status).toBe(200);
    for (const [response, kind, result] of [
      [denied, "ORIGIN_REJECTED", "FAILURE"], [csrfDenied, "CSRF_REJECTED", "FAILURE"],
      [failed, "LOGIN_PASSWORD", "FAILURE"], [passwordStep, "LOGIN_PASSWORD", "SUCCESS"], [ok, "LOGIN_FACTOR", "SUCCESS"],
    ] as const) {
      const requestId = response.headers["x-request-id"];
      await expect.poll(async () => await db.securityEvent.findFirst({ where: { requestId, kind } }), { timeout: 5000 })
        .toMatchObject({ kind, result, requestId, source: expect.stringMatching(/^[a-f0-9]{64}$/) });
      const stored = JSON.stringify(await db.securityEvent.findMany({ where: { requestId } }));
      for (const secret of [member.email, member.id, password, member.codes[0], client.address]) {
        expect(stored).not.toContain(secret);
      }
    }
    const [grants] = await db.$queryRaw<{ deletable: boolean; editable: boolean }[]>`SELECT
      has_table_privilege('public."SecurityEvent"', 'DELETE') AS deletable,
      has_table_privilege('public."SecurityEvent"', 'UPDATE') AS editable`;
    expect(grants).toEqual({ deletable: false, editable: false });
  });

  test("API не разрешает гостевой запрос с другого Origin", async () => {
    const rejected = await request.get("/api/session").set("Origin", "https://other.invalid");
    expect(rejected.status).toBe(403);
    expect(rejected.headers["access-control-allow-origin"]).toBeUndefined();
    expect(rejected.headers["set-cookie"]).toBeUndefined();
    const preflight = await request.options("/api/public/requests")
      .set("Origin", "https://other.invalid").set("Access-Control-Request-Method", "POST");
    expect(preflight.status).toBe(403);
    expect(preflight.headers["access-control-allow-origin"]).toBeUndefined();
    expect(preflight.headers["access-control-allow-credentials"]).toBeUndefined();
  });

  test("ошибки JSON и неподдерживаемый тип данных не возвращают содержимое запроса", async () => {
    const client = new Client();
    await client.send("get", "/session");
    const marker = randomUUID();
    for (const type of ["application/json", "text/plain"]) {
      const response = await request.post("/api/public/requests")
        .set("X-Forwarded-Proto", "https").set("X-Forwarded-For", client.address)
        .set("Cookie", client.cookie).set("Origin", origin).set("X-CSRF-Token", client.csrf)
        .set("Content-Type", type).send('{"name":"' + marker);
      expect(response.status).toBe(400);
      expect(response.body.error.code).toBe("VALIDATION");
      expect(response.body.error.requestId).toBe(response.headers["x-request-id"]);
      expect(response.text.includes(marker)).toBe(false);
    }
  });
  test("без подключения к PostgreSQL readiness возвращает 503", async () => {
    const unavailable = new URL(dbUrl);
    unavailable.port = "1";
    const isolated = createApp(readConfig({
      DATABASE_URL: unavailable.toString(), PUBLIC_ORIGIN: origin,
      TOTP_KEY: key, SESSION_SECRET: randomBytes(40).toString("hex"),
    }));
    try {
      const result = await supertest(isolated.app).get("/api/ready");
      expect(result.status).toBe(503);
      expect(result.body).toEqual({ ready: false });
    } finally { await isolated.close(); }
  });

  test("готовность, миграция, служебные роли", async () => {
    expect((await request.get("/api/ready")).body).toEqual({ ready: true });
    expect(await db.service.findUnique({ where: { id: serviceId }, select: { active: true } })).toEqual({ active: true });
    const [grants] = await db.$queryRaw<{ read: boolean; append: boolean; change: boolean; purge: boolean }[]>`
      SELECT has_table_privilege(current_user, '"Audit"', 'SELECT') AS read,
        has_table_privilege(current_user, '"Audit"', 'INSERT') AS append,
        has_table_privilege(current_user, '"Audit"', 'UPDATE') AS change,
        has_table_privilege(current_user, '"Audit"', 'TRUNCATE') AS purge`;
    expect(grants).toEqual({ read: true, append: true, change: false, purge: false });
  });
});

describe("этап 2 · аккаунты", () => {
  test("регистрация, нормализация, ротация, отказ промежуточной сессии, выход и повтор кода", async () => {
    const caller = new Client();
    const startSession = await caller.send("get", "/session");
    expect(startSession.header["cache-control"]).toBe("no-store");
    expect(startSession.header["set-cookie"][0]).toMatch(/Secure; SameSite=Strict/);
    const account = email();
    const start = await caller.send("post", "/v2/register/start", { name: "Тест", email: account.toUpperCase(), password, invitation: await inviteFor(account) });
    expect(start.status).toBe(201);
    expect(start.body.qr).toMatch(/^data:image\/png;base64,/);
    const first = token(start.body.secret);
    const finish = await caller.send("post", "/v2/register/finish", { code: first });
    expect(finish.status).toBe(201);
    expect(finish.body.user).toMatchObject({ email: account, role: "USER" });
    expect(Object.keys(finish.body.user).sort()).toEqual(["email", "id", "name", "role"]);
    expect(finish.body.codes).toHaveLength(8);
    const old = caller.cookie;
    expect((await caller.send("post", "/logout")).status).toBe(200);
    expect((await request.get("/api/tickets").set("Cookie", old)).status).toBe(401);
    await caller.send("get", "/session");
    expect((await caller.send("post", "/v2/login/password", { email: account, password })).status).toBe(200);
    const stage = caller.cookie;
    expect((await caller.send("get", "/tickets")).status).toBe(401);
    expect((await caller.send("get", "/admin/users")).status).toBe(401);
    expect((await caller.send("post", "/v2/login/factor", { method: "totp", code: first })).status).toBe(401);
    expect((await caller.send("post", "/v2/login/factor", { method: "recovery", code: finish.body.codes[0] })).status).toBe(200);
    expect(caller.cookie).not.toEqual(stage);
    expect((await request.get("/api/tickets").set("Cookie", stage)).status).toBe(401);
    expect((await caller.send("get", "/session")).body).not.toHaveProperty("codes");
  });

  test("открытая регистрация принимает 12 символов, требует TOTP и всегда выдаёт USER", async () => {
    const client = new Client();
    const address = email();
    const data = { email: address, name: "Открытая регистрация", password: "A9-!mK3/Qx2 " };
    await client.send("get", "/session");
    expect((await client.send("post", "/v2/register/start", { ...data, role: "ADMIN" })).status).toBe(400);
    const start = await client.send("post", "/v2/register/start", data);
    expect(start.status).toBe(201);
    expect((await client.send("get", "/tickets")).status).toBe(401);
    const finish = "/v2/register/finish";
    expect((await client.send("post", finish, {})).status).toBe(400);
    expect((await client.send("post", finish, { code: token(start.body.secret), role: "ADMIN" })).status).toBe(400);
    const stale = token(start.body.secret, Date.now() - 300_000);
    expect((await client.send("post", finish, { code: stale })).status).toBe(401);
    expect(await db.user.count({ where: { email: address } })).toBe(0);
    const result = await client.send("post", finish, { code: token(start.body.secret) });
    expect(result.status).toBe(201);
    expect(result.body.user.role).toBe("USER");
    expect(result.body.codes).toHaveLength(8);
    expect((await client.send("get", "/admin/users")).status).toBe(403);
    const row = await db.user.findUniqueOrThrow({ where: { email: address } });
    expect(row.passwordHash.startsWith("$argon2id$")).toBe(true);
    expect(await argon2.verify(row.passwordHash, data.password)).toBe(true);
    expect(await argon2.verify(row.passwordHash, data.password.trim())).toBe(false);
  });

  test("границы пароля считаются без обрезания по кодовым точкам Unicode", async () => {
    const guest = new Client();
    await guest.send("get", "/session");
    for (const candidate of ["x".repeat(11), "🔑".repeat(11), "123456789012", "x".repeat(129),
      "x".repeat(127) + "🔑a", "1234567890\u0000x"]) {
      const result = await guest.send("post", "/v2/register/start", { name: "Тест", email: email(), password: candidate });
      expect(result.status).toBe(400);
    }
    const candidate = "🔑".repeat(127) + "A";
    const address = email();
    const start = await guest.send("post", "/v2/register/start", { name: "Тест", email: address, password: candidate });
    expect(start.status).toBe(201);
    const finish = await guest.send("post", "/v2/register/finish", { code: token(start.body.secret) });
    expect(finish.status).toBe(201);
    const { passwordHash } = await db.user.findUniqueOrThrow({ where: { email: address } });
    expect(await argon2.verify(passwordHash, candidate)).toBe(true);
    expect(await argon2.verify(passwordHash, "🔑".repeat(127) + "B")).toBe(false);
    const login = new Client();
    await login.send("get", "/session");
    expect((await login.send("post", "/v2/login/password", { email: address, password: candidate + "B" })).status).toBe(400);
    expect((await login.send("post", "/v2/login/password", { email: address, password: candidate })).status).toBe(200);
    expect((await login.send("post", "/v2/login/factor", { method: "recovery", code: finish.body.codes[0] })).status).toBe(200);
  });

  test("открытая регистрация не меняет существующего администратора", async () => {
    const old = await fixture("ADMIN");
    const staff = await login(old);
    const snapshot = () => operator.user.findUniqueOrThrow({
      where: { id: old.id }, include: { codes: { orderBy: { digest: "asc" } } },
    });
    const before = await snapshot();
    const client = new Client();
    await client.send("get", "/session");
    const start = await client.send("post", "/v2/register/start",
      { email: old.email.toUpperCase(), name: "Другой", password: password + "!" });
    expect(start.status).toBe(201);
    expect(start.body.secret !== old.secret).toBe(true);
    expect((await client.send("post", "/v2/register/finish", { code: token(start.body.secret) })).status).toBe(401);
    expect(isDeepStrictEqual(before, await snapshot())).toBe(true);
    expect((await client.send("get", "/session")).body.user).toBeNull();
    expect((await staff.send("get", "/admin/users")).status).toBe(200);
    expect((await (await login(old, 1)).send("get", "/session")).body.user.id).toBe(old.id);
  });

  test("успешные регистрации с разных сессий расходуют общий лимит источника до хеширования", async () => {
    const ip = new Client().address;
    for (let i = 0; i < 6; i++) {
      const client = Object.assign(new Client(), { address: ip });
      await client.send("get", "/session");
      const start = await client.send("post", "/v2/register/start", { email: email(), name: "Тест", password });
      if (i === 5) {
        expect(start.status).toBe(429);
        expect(Number(start.headers["retry-after"])).toBeGreaterThan(0);
      } else {
        expect(start.status).toBe(201);
        expect((await client.send("post", "/v2/register/finish", { code: token(start.body.secret) })).status).toBe(201);
      }
    }
  }, 15000);

  test("на один email действует общий лимит и только одна незавершённая регистрация", async () => {
    const address = email();
    for (const expected of [201, 401, 401, 429]) {
      const client = new Client();
      await client.send("get", "/session");
      expect((await client.send("post", "/v2/register/start", { email: address, name: "Тест", password })).status).toBe(expected);
    }
    expect(await db.registrationEnrollment.count({ where: { email: address } })).toBe(1);
  });

  test("смена пароля требует текущего пароля и MFA, отзывает сессии, сохраняет CSRF и Origin", async () => {
    const account = await fixture();
    const client = await login(account);
    const other = await login(account, 1);
    const path = "/security/password";
    const change = { password, newPassword: "X9-#n8.Ax5Qz", method: "recovery", code: account.codes[2] };
    expect((await client.send("post", path, change, { csrf: "" })).status).toBe(403);
    expect((await client.send("post", path, change, { origin: "https://other.invalid" })).status).toBe(403);
    for (const newPassword of [password, "123456789012", "a".repeat(11), "a".repeat(129)]) {
      expect((await client.send("post", path, { ...change, newPassword })).status).toBe(400);
    }
    expect((await client.send("post", path, { ...change, code: account.codes[1] })).status).toBe(401);
    expect((await client.send("post", path, { ...change, password: password + "!" })).status).toBe(401);
    const oldToken = client.csrf;
    const oldCookie = client.cookie;
    expect((await client.send("post", path, change)).status).toBe(200);
    expect(client.csrf).not.toBe(oldToken);
    expect(client.cookie).not.toBe(oldCookie);
    expect((await other.send("get", "/tickets")).status).toBe(401);
    expect((await client.send("post", "/security/reauth",
      { password: change.newPassword, code: account.codes[3], method: "recovery" })).status).toBe(200);
    const fresh = new Client();
    await fresh.send("get", "/session");
    for (const candidate of [password, change.newPassword]) {
      await fresh.send("post", "/v2/login/password", { email: account.email, password: candidate });
      expect((await fresh.send("post", "/v2/login/factor", { method: "recovery", code: account.codes[4] })).status)
        .toBe(candidate === password ? 401 : 200);
    }
  });

  test("приглашение однократно, а сессия хранит только ссылку на состояние регистрации", async () => {
    const address = email();
    const invitation = await inviteFor(address);
    const clients = [new Client(), new Client()];
    await Promise.all(clients.map((client) => client.send("get", "/session")));
    const attempts = await Promise.all(clients.map((client) => client.send("post", "/v2/register/start",
      { email: address, name: "Новый пользователь", password, invitation })));
    expect(attempts.map(({ status }) => status).sort()).toEqual([201, 401]);
    const records = await db.registrationEnrollment.findMany({ where: { email: address } });
    expect(records).toHaveLength(1);
    const session = await db.session.findFirst({ where: { sess: { path: ["enrollment", "id"], equals: records[0].id } } });
    expect(session?.sess).toBeTruthy();
    expect(JSON.stringify(session?.sess)).not.toContain("passwordHash");
    expect(JSON.stringify(session?.sess)).not.toContain(address);
    const index = attempts.findIndex(({ status }) => status === 201);
    const winner = clients[index];
    const competing = Object.assign(new Client(), { cookie: winner.cookie, csrf: winner.csrf });
    const code = token(attempts[index].body.secret);
    const completed = await Promise.all([winner, competing].map((client) => client.send("post", "/v2/register/finish", { code })));
    expect(completed.map(({ status }) => status).sort()).toEqual([201, 401]);
    expect(await db.user.count({ where: { email: address } })).toBe(1);
  });

  test("ответы входа и регистрации нейтральны до подтверждения владения", async () => {
    const existing = await fixture();
    const inactive = await fixture();
    await operator.user.update({ where: { id: inactive.id }, data: { active: false } });
    const recoveryCode = (await fixture()).codes[0];
    const missing = email();
    const invalid = prepareInvitation(missing).code;
    const outcomes: [number, string[], number, string, number, string[], number, string][] = [];
    for (const address of [existing.email, inactive.email, missing]) {
      const client = new Client();
      await client.send("get", "/session");
      const login = await client.send("post", "/v2/login/password", { email: address, password });
      const factor = await client.send("post", "/v2/login/factor", { method:"recovery", code: recoveryCode });
      const signup = await client.send("post", "/v2/register/start",
        { email: address, name: "Новый пользователь", password, invitation: invalid });
      const finish = await client.send("post", "/v2/register/finish", { code: "000000" });
      outcomes.push([login.status, Object.keys(login.body).sort(), factor.status, factor.body.error?.code,
        signup.status, Object.keys(signup.body).sort(), finish.status, finish.body.error?.code]);
    }
    expect(outcomes[0]).toEqual([200, ["csrfToken"], 401, "INVALID_AUTH",
      401, ["error"], 401, "INVALID_AUTH"]);
    expect(outcomes.every((outcome) => JSON.stringify(outcome) === JSON.stringify(outcomes[0]))).toBe(true);
  });

  test("неверное, просроченное и выданное другому адресу приглашение не вызывают Argon2id", async () => {
    const address = email();
    const expired = prepareInvitation(address);
    await saveInvitation(operator, { ...expired.record, expiresAt: new Date(0) });
    const hash = vi.spyOn(argon2, "hash");
    try {
      for (const invitation of [prepareInvitation(address).code, expired.code, await inviteFor(email())]) {
        const client = new Client();
        await client.send("get", "/session");
        const result = await client.send("post", "/v2/register/start", { email: address, name: "Проверка", password, invitation });
        expect(result.status).toBe(401);
        expect(Object.keys(result.body)).toEqual(["error"]);
      }
      expect(hash).not.toHaveBeenCalled();
      expect(await db.registrationEnrollment.count({ where: { email: address } })).toBe(0);
      const client = new Client();
      await client.send("get", "/session");
      expect((await client.send("post", "/v2/register/start", { email: address, name: "Проверка", password,
        invitation: await inviteFor(address) })).status).toBe(201);
      expect(hash).toHaveBeenCalledOnce();
    } finally { hash.mockRestore(); }
  });

  test("последний разрешённый запрос пароля оставляет бюджет для TOTP", async () => {
    const account = await fixture();
    const client = new Client();
    await client.send("get", "/session");
    for (let count = 0; count < 12; count++) {
      expect((await client.send("post", "/v2/login/password", { email: account.email, password })).status).toBe(200);
    }
    const overflow = Object.assign(new Client(), { address: client.address });
    await overflow.send("get", "/session");
    expect((await overflow.send("post", "/v2/login/password", { email: account.email, password })).status).toBe(429);
    expect((await client.send("post", "/v2/login/factor", { method: "totp", code: token(account.secret) })).status).toBe(200);
  });

  test("регистрация отклоняет пароль из списка утечек и совпадение с именем", async () => {
    const caller = new Client();
    await caller.send("get", "/session");
    const address = email();
    const invitation = prepareInvitation(address).code;
    for (const [name, candidate] of [["Обычное имя", "123456789012345"], ["Совпадающий пароль", "Совпадающий пароль"]]) {
      const response = await caller.send("post", "/v2/register/start", { email: address, name, password: candidate, invitation });
      expect(response.status).toBe(400);
      expect(response.body.error.code).toBe("PASSWORD_POLICY");
    }
  });

  test("каждый TOTP и резервный код принимаются ровно одним из одновременных входов", async () => {
    for (const method of ["totp", "recovery"]) {
      const account = await fixture();
      const clients = [new Client(), new Client()];
      await Promise.all(clients.map(async (client) => {
        await client.send("get", "/session");
        expect((await client.send("post", "/v2/login/password", { email: account.email, password })).status).toBe(200);
      }));
      const code = method === "totp" ? token(account.secret) : account.codes[0];
      const results = await Promise.all(clients.map((client) => client.send("post", "/v2/login/factor", { method, code })));
      expect(results.map((result) => result.status).sort()).toEqual([200, 401]);
      if (method === "recovery") expect(await db.recoveryCode.count({ where: { userId: account.id } })).toBe(7);
    }
  });

  test("один парольный шаг нельзя завершить двумя разными резервными кодами", async () => {
    const account = await fixture();
    const first = new Client();
    await first.send("get", "/session");
    expect((await first.send("post", "/v2/login/password", { email: account.email, password })).status).toBe(200);
    const second = new Client();
    second.cookie = first.cookie;
    second.csrf = first.csrf;
    const results = await Promise.all([first, second].map((client, index) =>
      client.send("post", "/v2/login/factor", { method: "recovery", code: account.codes[index] })));
    expect(results.filter((item) => item.status === 200)).toHaveLength(1);
    expect([401, 403]).toContain(results.find((item) => item.status !== 200)?.status);
    expect(await db.recoveryCode.count({ where: { userId: account.id } })).toBe(7);
  });

  test("подстановка чужого зашифрованного секрета не даёт выполнить второй шаг", async () => {
    const original = await fixture();
    const target = await fixture();
    const row = await db.user.findUniqueOrThrow({ where: { id: original.id }, select: { totpCipher: true } });
    await operator.user.update({ where: { id: target.id }, data: { totpCipher: row.totpCipher } });
    const client = new Client();
    await client.send("get", "/session");
    expect((await client.send("post", "/v2/login/password", { email: target.email, password })).status).toBe(200);
    expect((await client.send("post", "/v2/login/factor", { method: "totp", code: token(original.secret) })).status).toBe(401);
    expect((await client.send("get", "/tickets")).status).toBe(401);
  });

  test("пароль: чужой бюджет замедляет вход, но не закрывает его владельцу с другого IP", async () => {
    const account = await fixture();
    const client = new Client();
    await client.send("get", "/session");
    const subject = bucketKey("password-subject", bucketKey("account", account.email));
    const source = bucketKey("password-source", ipKeyGenerator(client.address));
    const pair = bucketKey("password-pair", source + ":" + subject);
    const resetAt = new Date(Date.now() + 120_000);
    await operator.rateBucket.createMany({ data: [subject, source, pair].map(key => ({ key, hits: 11, resetAt })) });
    const result = await client.send("post", "/v2/login/password", {
      email: account.email.toUpperCase(), password: randomUUID(),
    });
    expect(result.status).toBe(200);
    expect((await client.send("get", "/session")).body.user).toBeNull();
    const factorKey = bucketKey("factor-subject", bucketKey("account", account.email));
    const incomplete = await client.send("post", "/v2/login/factor", { method: "recovery", code: account.codes[0] });
    expect(incomplete.status).toBe(401);
    expect(await operator.rateBucket.count({ where: { key: factorKey } })).toBe(0);
    const denied = await client.send("post", "/v2/login/password", { email: account.email, password });
    expect(denied.status).toBe(429);
    expect(Number(denied.headers["retry-after"])).toBeGreaterThan(0);
    expect((await operator.rateBucket.findUniqueOrThrow({ where: { key: subject } }))).toMatchObject({ hits: 13, resetAt });
    const owner = await login(account);
    expect((await owner.send("get", "/session")).body.user.id).toBe(account.id);
    expect((await operator.rateBucket.findUniqueOrThrow({ where: { key: factorKey } })).hits).toBe(1);
    expect((await operator.rateBucket.findUniqueOrThrow({ where: { key: subject } })).hits).toBe(14);
  });

  test("Origin обязателен для небезопасных методов, токен привязан к своей сессии", async () => {
    const one = new Client();
    const two = new Client();
    await Promise.all([one.send("get", "/session"), two.send("get", "/session")]);
    const absentOrigin = await request.post("/api/logout").set("Cookie", one.cookie).set("X-CSRF-Token", one.csrf).send({});
    const absentToken = await request.post("/api/logout").set("Cookie", one.cookie).set("Origin", origin).send({});
    const foreign = await one.send("post", "/logout", {}, { csrf: two.csrf });
    const future = await request.put("/api/future-command").send({});
    expect([absentOrigin, absentToken, foreign, future].map((res) => [res.status, res.body.error.code])).toEqual([
      [403, "ORIGIN"], [403, "CSRF"], [403, "CSRF"], [403, "ORIGIN"],
    ]);
  });

  test("повторное подтверждение ротирует токен", async () => {
    const account = await fixture();
    const caller = await login(account);
    const priorToken = caller.csrf;
    const verified = await caller.send("post", "/security/reauth", { method:"recovery", code: account.codes[1], password });
    expect(verified.status).toBe(200);
    expect(caller.csrf).not.toBe(priorToken);
    expect((await caller.send("post", "/logout", {}, { csrf: priorToken })).body.error.code).toBe("CSRF");
    expect((await caller.send("post", "/logout")).status).toBe(200);
  });

  test("Origin и CSRF проверяются до записи аккаунта и выхода", async () => {
    const caller = new Client();
    await caller.send("get", "/session");
    const address = email();
    expect((await caller.send("post", "/v2/register/start", { name: "Tester", email: address, password }, { origin: "https://other.invalid" })).status).toBe(403);
    expect((await caller.send("post", "/v2/register/start", { name: "Tester", email: address, password }, { csrf: "" })).status).toBe(403);
    expect(await db.user.count({ where: { email: address } })).toBe(0);
    const current = await login(await fixture());
    expect((await current.send("post", "/logout", {}, { csrf: "" })).status).toBe(403);
    expect((await current.send("get", "/session")).body.user).toBeTruthy();
  });

  test("замена и восстановление фактора, отзыв прежней сессии и обновление кодов", async () => {
    const account = await fixture();
    const primary = await login(account);
    const secondary = await login(account, 1);
    const first = await primary.send("post", "/security/factor/start", { method: "totp", code: token(account.secret), password });
    expect(first.status).toBe(200);
    const finish = await primary.send("post", "/security/factor/finish", { code: token(first.body.secret) });
    expect(finish.status).toBe(200);
    expect((await secondary.send("get", "/tickets")).status).toBe(401);
    expect((await primary.send("post", "/security/recovery/start", { password, method: "recovery", code: account.codes[2] })).status).toBe(401);
    const recovery = await primary.send("post", "/security/recovery/start", { password, method: "recovery", code: finish.body.codes[0] });
    expect(recovery.status).toBe(200);
    const recovered = await primary.send("post", "/security/factor/finish", { code: token(recovery.body.secret) });
    expect(recovered.status).toBe(200);
    expect((await primary.send("post", "/security/recovery-codes")).status).toBe(403);
    expect((await primary.send("post", "/security/reauth", { password, method: "recovery", code: recovered.body.codes[0] })).status).toBe(200);
    const next = await primary.send("post", "/security/recovery-codes");
    expect(next.body.codes).toHaveLength(8);
    const sessions = (await primary.send("get", "/security/sessions")).body.items;
    expect(sessions).toHaveLength(1);
    expect((await primary.send("post", "/security/sessions/revoke", { id: sessions[0].id })).body.error.code).toBe("REAUTH_REQUIRED");
    expect((await primary.send("post", "/security/reauth",
      { password, method: "recovery", code: next.body.codes[0] })).status).toBe(200);
    expect((await primary.send("post", "/security/sessions/revoke", { id: sessions[0].id })).status).toBe(200);
    expect((await primary.send("get", "/tickets")).status).toBe(401);
  });

  test("одновременные входы оставляют до четырёх сессий, а выпуск кодов отзывает другие", async () => {
    const member = await fixture();
    const first = await login(member);
    const others = await Promise.all([1, 2, 3, 4].map((index) => login(member, index)));
    expect((await first.send("get", "/tickets")).status).toBe(401);
    const primary = others[0];
    const listed = await primary.send("get", "/security/sessions");
    expect(listed.body.items).toHaveLength(4);
    expect(listed.body.items.every((item: { id: string }) => /^[a-f0-9]{64}$/.test(item.id))).toBe(true);
    expect((await primary.send("post", "/security/reauth",
      { method: "recovery", code: member.codes[5], password })).status).toBe(200);
    const lastCookie = primary.cookie;
    const updated = await primary.send("post", "/security/recovery-codes");
    expect(updated.status).toBe(200);
    expect(updated.body.csrfToken).toBeTruthy();
    expect(primary.cookie).not.toBe(lastCookie);
    expect((await primary.send("get", "/security/sessions")).body.items).toHaveLength(1);
    expect(await Promise.all(others.slice(1).map(async (client) =>
      (await client.send("get", "/tickets")).status))).toEqual([401, 401, 401]);
  });

  test("абсолютное время жизни и бездействие проверяются сервером", async () => {
    const account = await fixture();
    const client = await login(account);
    await db.$executeRaw`UPDATE "session" SET sess = jsonb_set(sess, '{auth,expiresAt}', '0') WHERE sess #>> '{auth,userId}' = ${account.id}`;
    expect((await client.send("get", "/tickets")).status).toBe(401);
    await db.$executeRaw`UPDATE "session" SET expire = CURRENT_TIMESTAMP - interval '1 minute' WHERE sess #>> '{auth,userId}' = ${account.id}`;
    expect((await client.send("get", "/session")).body.user).toBeNull();
  });

  test("конкурентный отзыв одной сессии срабатывает один раз и сессия не восстанавливается", async () => {
    const account = await fixture();
    const keeper = await login(account);
    const target = await login(account, 1);
    await keeper.send("post", "/security/reauth", { password, method: "recovery", code: account.codes[2] });
    const sessions = (await keeper.send("get", "/security/sessions")).body.items;
    const id = sessions.find((item: { current: boolean }) => !item.current).id;
    const duplicate = Object.assign(new Client(), { cookie: keeper.cookie, csrf: keeper.csrf });
    const responses = await Promise.all([keeper, duplicate].map((client) => client.send("post", "/security/sessions/revoke", { id })));
    expect(responses.map(({ status }) => status).sort()).toEqual([200, 404]);
    expect((await target.send("get", "/tickets")).status).toBe(401);
    expect((await keeper.send("get", "/security/sessions")).body.items).toHaveLength(1);
  });
});

describe("этап 3 · заявки", () => {
  test("одинаковые темы у двух владельцев: комментарии, история и счётчики после смены статуса", async () => {
    const subject = "Общий заголовок " + randomUUID();
    const owners = [];
    for (const body of ["Вопрос от первого автора", "Вопрос от второго автора"]) {
      const owner = await fixture();
      const client = await login(owner);
      const created = await create(client, subject);
      expect(created.status).toBe(201);
      const id: string = created.body.id;
      const comment = await client.send("post", "/tickets/" + id + "/comments", { body });
      expect(comment.status).toBe(201);
      expect(comment.body.comment.author.id).toBe(owner.id);
      owners.push({ client, id, ownerId: owner.id, body });
    }

    const [first, second] = owners;
    const snapshot = (id: string) => db.ticket.findUniqueOrThrow({
      where: { id },
      include: { comments: true, history: true },
    });
    const before = await snapshot(second.id);
    const admin = await verifiedAdmin();
    const query = "?q=" + encodeURIComponent(subject);
    const queue = await admin.client.send("get", "/admin/tickets" + query);
    expect(queue.status).toBe(200);
    expect(queue.body.total).toBe(2);
    expect(queue.body.items).toEqual(expect.arrayContaining(owners.map(({ id, ownerId }) =>
      expect.objectContaining({ id, owner: expect.objectContaining({ id: ownerId }), status: "NEW" }))));

    const changed = await admin.client.send("patch", "/admin/tickets/" + first.id, {
      status: "IN_PROGRESS", version: 0,
    });
    expect(changed.status).toBe(200);
    expect(await snapshot(second.id)).toEqual(before);
    expect(await db.audit.count({ where: {
      actorId: admin.account.id, action: "TICKET_STATUS", objectId: first.id,
    } })).toBe(1);

    for (const { client, id, ownerId, body } of owners) {
      const updated = id === first.id;
      const status = updated ? "IN_PROGRESS" : "NEW";
      const list = await client.send("get", "/tickets" + query + "&pageSize=1");
      expect(list.status).toBe(200);
      expect(list.body).toMatchObject({
        items: [{ id, status }], total: 1,
        counts: { NEW: updated ? 0 : 1, IN_PROGRESS: updated ? 1 : 0, CLOSED: 0 },
      });
      const detail = await client.send("get", "/tickets/" + id);
      expect(detail.status).toBe(200);
      expect(detail.body).toMatchObject({
        ticket: { id, owner: { id: ownerId }, status, version: updated ? 1 : 0 },
        commentsTotal: 1, comments: [{ body, author: { id: ownerId } }],
        history: [
          { to: "NEW", actor: { id: ownerId } },
          ...(updated ? [{ from: "NEW", to: "IN_PROGRESS", actor: { id: admin.account.id } }] : []),
        ],
      });
    }
  });

  test("списки, счётчики, поиск, отсутствующая и чужая карточки", async () => {
    const owner = await fixture();
    const otherOwner = await fixture();
    const client = await login(owner);
    const other = await login(otherOwner);
    expect((await client.send("get", "/tickets")).body).toMatchObject({ items: [], total: 0, counts: { NEW: 0 } });
    const first = await create(client, "Монитор % в кабинете");
    const second = await create(other, "Ноутбук другого пользователя");
    expect([first.status, second.status]).toEqual([201, 201]);
    expect((await client.send("get", "/tickets?q=" + encodeURIComponent("Монитор"))).body).toMatchObject({ total: 1, counts: { NEW: 1 } });
    expect((await client.send("get", "/tickets?q=" + encodeURIComponent("%"))).body.total).toBe(1);
    expect((await client.send("get", "/tickets?q=" + encodeURIComponent("Ноутбук"))).body).toMatchObject({ total: 0, counts: { NEW: 0 } });
    expect((await client.send("get", "/tickets?pageSize=51")).status).toBe(400);
    expect((await client.send("get", "/tickets/" + second.body.id)).body.error.code).toBe("NOT_FOUND");
    expect((await client.send("get", "/tickets/" + randomUUID())).body.error.code).toBe("NOT_FOUND");
    expect((await client.send("post", "/tickets/" + second.body.id + "/comments", { body: "Комментарий" })).status).toBe(404);
    expect(await db.comment.count({ where: { ticketId: second.body.id } })).toBe(0);
    expect((await client.send("post", "/tickets/" + first.body.id + "/comments", { body: "x".repeat(2001) })).status).toBe(400);
    expect((await client.send("post", "/tickets/" + first.body.id + "/comments", { body: "Проверка автора", authorId: otherOwner.id })).status).toBe(400);
    const comment = await client.send("post", "/tickets/" + first.body.id + "/comments", { body: "Проверка автора" });
    expect(comment.body.comment.author.id).toBe(owner.id);
    expect((await client.send("get", "/tickets/" + first.body.id)).body.commentsTotal).toBe(1);
  });

  test("граница API отвергает лишние полномочия во всех командах записи", async () => {
    const guest = new Client();
    await guest.send("get", "/session");
    const account = await fixture("ADMIN");
    const admin = await login(account);
    const id = randomUUID();
    const code = account.codes[1];
    const invitedAddress = email();
    const commands = [
      [guest, "post", "/v2/register/start", { email: invitedAddress, name: "Пользователь", password, invitation: prepareInvitation(invitedAddress).code }],
      [guest, "post", "/v2/register/finish", { code: "000000" }],
      [guest, "post", "/v2/login/password", { email: invitedAddress, password }],
      [guest, "post", "/v2/login/factor", { method: "recovery", code }],
      [guest, "post", "/logout", {}],
      [admin, "post", "/security/reauth", { method: "recovery", code, password }],
      [admin, "post", "/security/password", { method: "recovery", code, password, newPassword: password + "!" }],
      [admin, "post", "/security/recovery/start", { method: "recovery", code, password }],
      [admin, "post", "/security/factor/start", { method: "totp", code: "000000", password }],
      [admin, "post", "/security/factor/finish", { code: "000000" }],
      [admin, "post", "/security/recovery-codes", {}],
      [admin, "post", "/security/sessions/revoke", { id: "a".repeat(64) }],
      [admin, "post", "/tickets", { subject: "Данные", description: "Описание", serviceId }],
      [admin, "post", "/tickets/" + id + "/comments", { body: "Комментарий" }],
      [admin, "patch", "/admin/tickets/" + id, { status: "IN_PROGRESS", version: 0 }],
      [admin, "patch", "/admin/users/" + id, { active: true }],
      [admin, "patch", "/v2/admin/users/" + id + "/role", { action: "promote" }],
      [admin, "post", "/admin/services", { name: "Услуга", description: "Описание" }],
      [admin, "patch", "/admin/services/" + id, { version: 0, active: false }],
    ] as const;
    for (const [client, method, endpoint, body] of commands) {
      const response = await client.send(method, endpoint, { ...body, ownerId: id, authorId: id, role: "ADMIN" });
      expect(response.status, endpoint).toBe(400);
      expect(response.body.error.code).toBe("VALIDATION");
    }
  });

  test("нормализация учитывает Unicode, а формы query и ограничений проверяются строго", async () => {
    const member = await fixture();
    const client = await login(member);
    const accepted = await create(client, "Заявка е\u0308");
    expect(accepted.status).toBe(201);
    expect((await db.ticket.findUniqueOrThrow({ where: { id: accepted.body.id } })).subject).toBe("Заявка ё");
    expect((await create(client, "Заявка\u0000")).status).toBe(400);
    expect((await create(client, "😀".repeat(141))).status).toBe(400);
    for (const query of ["page=0x2", "page=1e2", "page=1&page=2", "page[]=1", "unknown=1"]) {
      expect((await client.send("get", "/tickets?" + query)).status).toBe(400);
    }
    expect((await client.send("get", "/session?anything=1")).status).toBe(400);
  });

  test("поиск заявок находит проценты, подчёркивания и обратную косую черту буквально", async () => {
    const client = await login(await fixture());
    const prefix = randomUUID() + " ";
    const subjects = ["%", "_", "\\"].map((symbol) => prefix + symbol + " literal");
    for (const subject of [...subjects, prefix + "x literal"]) expect((await create(client, subject)).status).toBe(201);
    for (const subject of subjects) {
      const result = await client.send("get", "/tickets?q=" + encodeURIComponent(subject));
      expect(result.body.items.map((row: { subject: string }) => row.subject)).toEqual([subject]);
    }
  });

  test("параллельное создание соблюдает квоту 10 и не затрагивает другого пользователя", async () => {
    const owner = await fixture();
    const client = await login(owner);
    for (let index = 0; index < 9; index++) expect((await create(client, "Заявка " + index)).status).toBe(201);
    const results = await Promise.all([create(client, "Параллельная A"), create(client, "Параллельная B")]);
    expect(results.map((r) => r.status).sort()).toEqual([201, 409]);
    expect(await db.ticket.count({ where: { ownerId: owner.id } })).toBe(10);
    expect((await create(await login(await fixture()), "Заявка другого клиента")).status).toBe(201);
  });
});

describe("этап 4 · админка", () => {
  test("списки администрирования доступны ADMIN, личные списки остаются раздельными", async () => {
    const guest = new Client();
    await guest.send("get", "/session");
    const first = await login(await fixture());
    const second = await login(await fixture());
    const staff = await login(await fixture("ADMIN"));
    for (const [client, status] of [[guest, 401], [first, 403], [second, 403], [staff, 200]] as const) {
      for (const path of ["/admin/users", "/admin/services", "/admin/audit", "/admin/tickets", "/admin/guest-requests"]) {
        expect((await client.send("get", path)).status, path).toBe(status);
      }
      const tickets = await client.send("get", "/tickets");
      expect(tickets.status).toBe(client === guest ? 401 : 200);
      if (client !== guest) expect(tickets.body.total).toBe(0);
    }
  });

  test("поля ответов, разрешение конфликтов, аудит, деактивация услуги и блокировка", async () => {
    const owner = await fixture();
    const admin = await fixture("ADMIN");
    const user = await login(owner);
    const staff = await login(admin);
    expect((await user.send("get", "/admin/users")).status).toBe(403);
    const listing = await staff.send("get", "/admin/users?q=" + owner.email);
    await expect.poll(async () => await db.securityEvent.findFirst({ where: {
      requestId: listing.headers["x-request-id"], kind: "ADMIN_USERS_READ", result: "SUCCESS",
    } }), { timeout: 5000 }).toBeTruthy();
    expect(Object.keys(listing.body.items[0]).sort()).toEqual(["active", "createdAt", "email", "id", "name", "role"]);
    const candidate = { name: "Услуга " + randomUUID(), description: "Описание" };
    for (const [method, endpoint, body] of [
      ["post", "/admin/services", candidate],
      ["patch", "/admin/services/" + serviceId, { version: 0, active: false }],
      ["patch", "/admin/users/" + owner.id, { active: false }],
      ["patch", "/admin/tickets/" + randomUUID(), { version: 0, status: "IN_PROGRESS" }],
    ] as const) {
      expect((await staff.send(method, endpoint, body)).body.error.code).toBe("REAUTH_REQUIRED");
    }
    expect(await db.user.count({ where: { id: owner.id, active: true } })).toBe(1);
    expect((await staff.send("post", "/security/reauth", { method: "recovery", code: admin.codes[1], password })).status).toBe(200);
    const service = await staff.send("post", "/admin/services", candidate);
    expect(service.status).toBe(201);
    const ticket = await create(user, "Обращение для админки", service.body.id);
    const ticketId = ticket.body.id;
    const url = "/admin/tickets/" + ticketId;
    expect((await staff.send("patch", url, { version: 0, status: "CLOSED" })).status).toBe(409);
    expect(await db.statusEvent.count({ where: { ticketId } })).toBe(1);
    const results = await Promise.all([1, 2].map(() => staff.send("patch", url, { version: 0, status: "IN_PROGRESS" })));
    expect(results.map((r) => r.status).sort()).toEqual([200, 409]);
    expect((await staff.send("post", "/tickets/" + ticketId + "/comments", { body: "Ответ поддержки" })).status).toBe(201);
    expect((await staff.send("patch", url, { version: 1, status: "CLOSED" })).status).toBe(200);
    expect(await db.audit.count({ where: { objectId: ticketId, action: "TICKET_STATUS" } })).toBe(2);
    expect(await db.statusEvent.count({ where: { ticketId } })).toBe(3);
    expect(await db.ticket.findUnique({ where: { id: ticketId }, select: { status: true, version: true } })).toEqual({ status: "CLOSED", version: 2 });
    expect((await staff.send("patch", "/admin/services/" + service.body.id, { version: service.body.version, active: false, description: "Обновление" })).status).toBe(200);
    expect((await user.send("get", "/tickets/" + ticketId)).body.comments[0].body).toBe("Ответ поддержки");
    expect((await create(user, "Услуга больше недоступна", service.body.id)).status).toBe(409);
    expect(await db.ticket.count({ where: { serviceId: service.body.id } })).toBe(1);
    const account = "/admin/users/" + owner.id;
    expect((await staff.send("patch", account, { active: false })).status).toBe(200);
    expect((await user.send("get", "/tickets")).status).toBe(401);
    expect((await staff.send("patch", account, { active: true })).status).toBe(200);
    expect((await user.send("get", "/tickets")).status).toBe(401);
    expect((await (await login(owner, 1)).send("get", "/tickets")).body.total).toBe(1);
    const audit = await staff.send("get", "/admin/audit");
    expect(audit.body.items).toContainEqual(expect.objectContaining({ action: "USER_BLOCK", objectId: owner.id }));
  });

  test("только CLI повышает роль, понижение требует подтверждения и отзывает прежний вход", async () => {
    const staff = await fixture("ADMIN");
    const target = await fixture();
    const admin = await login(staff);
    const previous = await login(target);
    const endpoint = "/v2/admin/users/" + target.id + "/role";
    expect((await admin.send("patch", endpoint, { action: "demote" })).body.error.code).toBe("REAUTH_REQUIRED");
    expect((await previous.send("patch", endpoint, { action: "promote" })).status).toBe(403);
    const sessions = await admin.send("get", "/security/sessions");
    const sessionId = sessions.body.items[0].id;
    expect((await admin.send("post", "/security/sessions/revoke", { id: sessionId })).body.error.code).toBe("REAUTH_REQUIRED");
    expect((await admin.send("post", "/security/reauth", { method: "recovery", code: staff.codes[1], password })).status).toBe(200);
    expect((await admin.send("patch", "/v2/admin/users/" + staff.id + "/role", { action: "demote" })).status).toBe(403);
    expect((await admin.send("patch", endpoint, { role: "ADMIN" })).status).toBe(400);
    expect((await admin.send("patch", endpoint, { action: "promote" })).status).toBe(400);
    const [row] = await db.$queryRaw<{ allowed: boolean }[]>`
      SELECT desk_priv.change_user(${staff.id}::uuid, 0, ${target.id}::uuid, 'promote') AS allowed`;
    expect(row.allowed).toBe(false);
    expect((await previous.send("get", "/admin/users")).status).toBe(403);
    const input = { operator: staff.email, target: target.email, id: target.id, password, code: token(staff.secret) };
    await expect(promoteAdmin(operator, vault, { ...input, code: "invalid" })).rejects.toThrow();
    await expect(promoteAdmin(operator, vault, { ...input, target: email() })).rejects.toThrow();
    await promoteAdmin(operator, vault, input);
    expect(await operator.audit.count({ where: { action: "USER_PROMOTE", objectId: target.id } })).toBe(1);
    expect((await previous.send("get", "/tickets")).status).toBe(401);
    const elevated = await login(target, 1);
    expect((await elevated.send("get", "/admin/users")).status).toBe(200);
    expect((await admin.send("patch", endpoint, { action: "demote" })).body.role).toBe("USER");
    expect((await elevated.send("get", "/admin/users")).status).toBe(401);
  });

  test("две конкурирующие блокировки оставляют активного ADMIN", async () => {
    const url = process.env.TEST_MIGRATION_DATABASE_URL;
    if (!url || new URL(url).pathname !== "/sentineldesk_test") throw new Error("Set TEST_MIGRATION_DATABASE_URL for the admin race test");
    const migration = connectDatabase(url, 2);
    const first = await fixture("ADMIN");
    const second = await fixture("ADMIN");
    const others: { id: string }[] = await migration.user.findMany({
      where: { role: "ADMIN", active: true, id: { notIn: [first.id, second.id] } }, select: { id: true },
    });
    try {
      await migration.user.updateMany({ where: { id: { in: others.map((row) => row.id) } }, data: { active: false } });
      const clients = [await login(first), await login(second)];
      for (const [index, account] of [first, second].entries()) {
        expect((await clients[index].send("post", "/security/reauth", { method: "recovery", code: account.codes[1], password })).status).toBe(200);
      }
      const results = await Promise.all([second, first].map((account, index) =>
        clients[index].send("patch", "/admin/users/" + account.id, { active: false })));
      expect(results.filter((result) => result.status === 200)).toHaveLength(1);
      expect([401, 403, 409]).toContain(results.find((result) => result.status !== 200)?.status);
      expect(await db.user.count({ where: { role: "ADMIN", active: true } })).toBe(1);
      const survivor = results.findIndex(result => result.status === 200);
      const id = [first, second][survivor].id;
      const before = await db.user.findUnique({ where: { id } });
      const blocked = await clients[survivor].send("patch", "/admin/users/" + id, { active: false });
      expect(blocked.status).toBe(409);
      expect(await db.user.findUnique({ where: { id } })).toEqual(before);
      expect(await db.audit.count({ where: { objectId: id, action: "USER_BLOCK" } })).toBe(0);
    } finally {
      await migration.user.updateMany({ where: { id: { in: others.map((row) => row.id) } }, data: { active: true } });
      await migration.$disconnect();
    }
  });
});

async function verifiedAdmin() {
  const account = await fixture("ADMIN");
  const client = await login(account);
  expect((await client.send("post", "/security/reauth", {
    method: "recovery", code: account.codes[1], password,
  })).status).toBe(200);
  return { account, client };
}

describe("версионирование услуг", () => {
  test("чтение, изменение и отказ устаревшей форме без лишней записи аудита", async () => {
    const { client } = await verifiedAdmin();
    const name = "Service " + randomUUID();
    const created = await client.send("post", "/admin/services", { name, description: "Initial" });
    expect(created.status).toBe(201);
    const { id, version } = created.body;
    expect(version).toBe(0);
    const path = "/admin/services/" + id;
    for (const data of [{ active: false }, { version }, { version: -1, active: false }]) {
      expect((await client.send("patch", path, data)).status).toBe(400);
    }
    const result = await client.send("patch", path, { version, description: "Updated" });
    expect(result.status).toBe(200);
    expect(result.body).toMatchObject({ version: 1, description: "Updated" });
    for (const path of ["/admin/services", "/services", "/public/services"]) {
      const list = await client.send("get", path + "?q=" + encodeURIComponent(name));
      expect(list.body.items).toMatchObject([{ id, version: 1 }]);
    }
    const before = await db.service.findUniqueOrThrow({ where: { id } });
    expect((await client.send("patch", path, { version, active: false })).status).toBe(409);
    expect(await db.service.findUnique({ where: { id } })).toEqual(before);
    expect(await db.audit.count({ where: { objectId: id } })).toBe(2);
  });

  test("два ADMIN правят одну версию — сохраняется только подтверждённая правка", async () => {
    const a = await verifiedAdmin(), b = await verifiedAdmin();
    const { id } = await operator.service.create({ data: { name: randomUUID(), description: "Initial" } });
    const descriptions = ["First", "Second"];
    const results = await Promise.all([a, b].map(({ client }, index) =>
      client.send("patch", "/admin/services/" + id, { version: 0, description: descriptions[index] })));
    expect(results.map(r => r.status).sort()).toEqual([200, 409]);
    const winner = results.findIndex(r => r.status === 200);
    expect(results[winner].body.version).toBe(1);
    expect(await db.service.findUnique({ where: { id } })).toMatchObject({ version: 1, description: descriptions[winner] });
    expect(await db.audit.findMany({ where: { objectId: id } })).toMatchObject([
      { actorId: [a, b][winner].account.id, action: "SERVICE_EDIT" },
    ]);
  });
});

describe("регрессия административных транзакций", () => {
  test("через пять минут требуется новое подтверждение", async () => {
    const { client } = await verifiedAdmin();
    const row = await operator.service.create({ data: { name: randomUUID(), description: "Initial" } });
    const clock = vi.spyOn(Date, "now").mockReturnValue(Date.now() + 301000);
    try {
      const res = await client.send("patch", "/admin/services/" + row.id, { version: 0, active: false });
      expect(res.status).toBe(403);
      expect(res.body.error.code).toBe("REAUTH_REQUIRED");
    } finally { clock.mockRestore(); }
    expect(await db.service.findUnique({ where: { id: row.id } })).toEqual(row);
    expect(await db.audit.count({ where: { objectId: row.id } })).toBe(0);
  });

  test("совместные блокировка и понижение другого ADMIN сохраняют оба изменения", async () => {
    const a = await verifiedAdmin(), b = await verifiedAdmin(), target = await fixture("ADMIN");
    const path = "/admin/users/" + target.id;
    const pair = await Promise.all([
      a.client.send("patch", path, { active: false }),
      b.client.send("patch", "/v2" + path + "/role", { action: "demote" }),
    ]);
    expect(pair.map(r => r.status)).toEqual([200, 200]);
    expect(await db.user.findUnique({ where: { id: target.id } })).toMatchObject({ active: false, role: "USER", sessionVersion: 2 });
    expect(await db.audit.count({ where: { objectId: target.id } })).toBe(2);
  });

  test("один переход из двух для гостевой заявки", async () => {
    const a = await verifiedAdmin(), b = await verifiedAdmin();
    const { id } = await operator.guestRequest.create({ data: { serviceId, name: "Guest", email: email(), description: "Support" } });
    const states = ["IN_PROGRESS", "REJECTED"];
    const pair = await Promise.all([a, b].map(({ client }, index) =>
      client.send("patch", "/admin/guest-requests/" + id, { version: 0, status: states[index] })));
    expect(pair.map(r => r.status).sort()).toEqual([200, 409]);
    expect(await db.guestRequest.findUnique({ where: { id } })).toMatchObject({
      version: 1, status: states[pair.findIndex(r => r.status === 200)],
    });
    expect(await db.audit.count({ where: { objectId: id } })).toBe(1);
  });
});

test("отзыв параллельно с правкой услуги сохраняет согласованность записи и журнала", async () => {
  const { account, client } = await verifiedAdmin();
  const keeper = await login(account, 2);
  expect((await keeper.send("post", "/security/reauth", {
    method: "recovery", code: account.codes[3], password,
  })).status).toBe(200);
  const sessions = (await keeper.send("get", "/security/sessions")).body.items;
  const target = sessions.find((item: { current: boolean }) => !item.current);
  const row = await operator.service.create({ data: { name: randomUUID(), description: "Initial" } });
  const [update, revoke] = await Promise.all([
    client.send("patch", "/admin/services/" + row.id, { version: 0, description: "Changed" }),
    keeper.send("post", "/security/sessions/revoke", { id: target.id }),
  ]);
  expect(revoke.status).toBe(200);
  expect([200, 401, 403]).toContain(update.status);
  const applied = update.status === 200;
  const stored = await db.service.findUnique({ where: { id: row.id } });
  expect(stored).toEqual(applied ? { ...row, description: "Changed", version: 1 } : row);
  expect(await db.audit.count({ where: { objectId: row.id } })).toBe(Number(applied));
  expect((await client.send("get", "/admin/services")).status).toBe(401);
  expect(await db.service.findUnique({ where: { id: row.id } })).toEqual(stored);
});

function bucketKey(scope: string, value: string) {
  return createHmac("sha256", config.SESSION_SECRET).update("rate:v1:" + scope + ":" + value).digest("hex");
}

test("доверие к proxy ограничено настроенным адресом на первом переходе", () => {
  const trust = application.app.get("trust proxy fn");
  expect(trust(config.APP_PROXY_IP, 0)).toBe(true);
  expect(trust(config.APP_PROXY_IP, 1)).toBe(false);
  expect(trust("192.0.2.224", 0)).toBe(false);
});

describe("MFA rate limiting: атомарный резерв и разделённые бюджеты", () => {
  test("предел источника действует между аккаунтами отдельно для пароля и фактора", async () => {
    const limits = setupLimits(db, config);
    try {
      const ip = new Client().address;
      const account = limits.account(email());
      const key = bucketKey("password-source", ipKeyGenerator(ip));
      await operator.rateBucket.create({ data: { key, hits: 24, resetAt: new Date(Date.now() + 120_000) } });
      const req = { ip } as Request;
      const res = { set: vi.fn(), locals: {} } as unknown as Response;
      const next = vi.fn();
      await expect(limits.auth("password", () => account).before(req, res, next)).rejects.toMatchObject({ status: 429 });
      expect(next).not.toHaveBeenCalled();
      await limits.auth("factor", () => account).before(req, res, next);
      expect(next).toHaveBeenCalledOnce();
    } finally { limits.close(); }
  });

  test.each(["password", "factor"] as const)("%s: один свободный слот, два параллельных резерва", async (scope) => {
    const limits = setupLimits(db, config);
    try {
      const account = limits.account(email());
      const subject = bucketKey(scope + "-subject", account);
      const ip = new Client().address;
      const source = bucketKey(scope + "-source", ipKeyGenerator(ip));
      const pair = bucketKey("password-pair", source + ":" + subject);
      const resetAt = new Date(Date.now() + 120_000);
      const data = [{ key: subject, hits: scope === "factor" ? 11 : 13, resetAt }];
      if (scope === "password") data.push({ key: pair, hits: 2, resetAt });
      await operator.rateBucket.createMany({ data });
      const guard = limits.auth(scope, () => account);
      const reserve = async (ip: string) => {
        const next = vi.fn();
        await guard.before({ ip } as Request, { set: vi.fn(), locals: {} } as unknown as Response, next);
        expect(next).toHaveBeenCalledOnce();
      };
      const results = await Promise.allSettled([reserve(ip), reserve(ip)]);
      expect(results.filter(result => result.status === "fulfilled")).toHaveLength(1);
      expect(results.find(result => result.status === "rejected")).toMatchObject({ reason: { status: 429 } });
      const key = scope === "factor" ? subject : pair;
      expect(await operator.rateBucket.findUniqueOrThrow({ where: { key } }))
        .toMatchObject({ hits: scope === "factor" ? 13 : 4, resetAt });
      if (scope === "factor") await expect(reserve(new Client().address)).rejects.toMatchObject({ status: 429 });
      await operator.rateBucket.update({ where: { key }, data: { resetAt: new Date(0) } });
      await reserve(ip);
      expect((await operator.rateBucket.findUniqueOrThrow({ where: { key } })).hits).toBe(1);
    } finally { limits.close(); }
  });

  const accountSubject = (address: string) => bucketKey("account", address);
  const factorSourceKey = (address: string) => bucketKey("factor-source", ipKeyGenerator(address));
  const factorSubjectKey = (address: string) => bucketKey("factor-subject", accountSubject(address));
  const wrongTotpCodes = (secret: string, count: number) => {
    const now = Date.now();
    const valid = new Set(Array.from({ length: 7 }, (_, index) => token(secret, now + (index - 3) * 30_000)));
    const codes: string[] = [];
    for (let candidate = 100000; codes.length < count; candidate++) {
      const code = String(candidate);
      if (!valid.has(code)) codes.push(code);
    }
    return codes;
  };

  test("A · 40 параллельных неверных TOTP допускают не более 12 проверок и окно восстанавливает лимит", async () => {
    const account = await fixture();
    const client = new Client();
    await client.send("get", "/session");
    expect((await client.send("post", "/v2/login/password", { email: account.email, password })).status).toBe(200);
    const codes = wrongTotpCodes(account.secret, 40);
    const results = await Promise.all(codes.map((code) =>
      client.send("post", "/v2/login/factor", { method: "totp", code })));
    const checked = results.filter((result) => result.status === 401);
    expect(checked).toHaveLength(12);
    expect(checked.every((result) => result.body.error.code === "INVALID_AUTH")).toBe(true);
    expect(results.filter((result) => result.status === 429)).toHaveLength(28);
    const buckets = await db.rateBucket.findMany({ where: { key: { in: [
      factorSourceKey(client.address), factorSubjectKey(account.email),
    ] } } });
    expect(buckets.find((bucket) => bucket.key === factorSourceKey(client.address))?.hits).toBe(40);
    expect(buckets.find((bucket) => bucket.key === factorSubjectKey(account.email))?.hits).toBe(40);
    expect((await client.send("post", "/v2/login/factor", { method: "totp", code: token(account.secret) })).status).toBe(429);
    await db.rateBucket.updateMany({ where: { key: { in: [
      factorSourceKey(client.address), factorSubjectKey(account.email),
    ] } }, data: { resetAt: new Date(0) } });
    expect((await client.send("post", "/v2/login/factor", { method: "totp", code: token(account.secret) })).status).toBe(200);
  });

  test("B · неверный пароль с чужим email не расходует MFA-бюджет администратора", async () => {
    const admin = await fixture("ADMIN");
    const firstAttacker = new Client();
    const attackerAddress = firstAttacker.address;
    const attackerSessions = [firstAttacker];
    for (let index = 1; index < 4; index++) {
      const client = new Client();
      client.address = attackerAddress;
      attackerSessions.push(client);
    }
    for (const client of attackerSessions) await client.send("get", "/session");
    const codes = wrongTotpCodes(admin.secret, 40);
    let codeIndex = 0;
    for (const client of attackerSessions) {
      expect((await client.send("post", "/v2/login/password",
        { email: admin.email, password: password + "!" })).status).toBe(200);
      for (let attempt = 0; attempt < 6; attempt++) {
        expect((await client.send("post", "/v2/login/factor",
          { method: "totp", code: codes[codeIndex++] })).status).toBe(401);
      }
    }
    expect((await db.rateBucket.findUnique({ where: { key: factorSubjectKey(admin.email) } }))?.hits ?? 0).toBe(0);
    const victim = new Client();
    await victim.send("get", "/session");
    expect((await victim.send("post", "/v2/login/password", { email: admin.email, password })).status).toBe(200);
    expect((await victim.send("post", "/v2/login/factor",
      { method: "totp", code: token(admin.secret) })).status).toBe(200);
    expect((await victim.send("post", "/security/reauth",
      { method: "recovery", code: admin.codes[0], password })).status).toBe(200);
    expect((await db.rateBucket.findUnique({ where: { key: factorSubjectKey(admin.email) } }))?.hits).toBe(2);
    expect((await attackerSessions[3].send("post", "/v2/login/factor",
      { method: "totp", code: codes[codeIndex] })).status).toBe(429);
  });

  test("C · отдельные источники не делят MFA-бюджет, а лимит источника остаётся включённым", async () => {
    const target = await fixture();
    const first = new Client();
    const second = new Client();
    for (const client of [first, second]) {
      await client.send("get", "/session");
      expect((await client.send("post", "/v2/login/password",
        { email: target.email, password: "Incorrect password for isolation" })).status).toBe(200);
    }
    const codes = wrongTotpCodes(target.secret, 40);
    const burst = await Promise.all(codes.slice(0, 24).map((code) =>
      first.send("post", "/v2/login/factor", { method: "totp", code })));
    expect(burst.every((result) => result.status === 401)).toBe(true);
    expect((await first.send("post", "/v2/login/factor",
      { method: "totp", code: codes[24] })).status).toBe(429);
    expect((await second.send("post", "/v2/login/factor",
      { method: "totp", code: codes[25] })).status).toBe(401);
    expect((await db.rateBucket.findUnique({ where: { key: factorSubjectKey(target.email) } }))?.hits ?? 0).toBe(0);
    const owner = new Client();
    await owner.send("get", "/session");
    expect((await owner.send("post", "/v2/login/password", { email: target.email, password })).status).toBe(200);
    expect((await owner.send("post", "/v2/login/factor",
      { method: "totp", code: token(target.secret) })).status).toBe(200);
  });

  test("C · непроверенный сокет не доверяет X-Forwarded-For как источнику", async () => {
    const isolatedSecret = randomBytes(40).toString("hex");
    const isolated = createApp({ ...config, SESSION_SECRET: isolatedSecret, APP_PROXY_IP: "192.0.2.99" });
    try {
      const forged = Array.from({ length: 48 }, (_, index) => "198.18.0." + (index + 1));
      for (const address of forged) {
        const result = await supertest(isolated.app).get("/api/session")
          .set("X-Forwarded-Proto", "https").set("X-Forwarded-For", address);
        expect(result.status).toBe(200);
      }
      const blocked = await supertest(isolated.app).get("/api/session")
        .set("X-Forwarded-Proto", "https").set("X-Forwarded-For", "198.18.0.200");
      expect(blocked.status).toBe(429);
      const forgedKeys = [...forged, "198.18.0.200"].map((address) =>
        createHmac("sha256", isolatedSecret).update("rate:v1:guest-session:" + ipKeyGenerator(address)).digest("hex"));
      expect(await db.rateBucket.findFirst({ where: { key: { in: forgedKeys } } })).toBeNull();
    } finally { await isolated.close(); }
  });

  test("входящий Brotli-JSON отклоняется до распаковки, обычный JSON продолжает работать", async () => {
    const client = new Client();
    await client.send("get", "/session");
    const raw = Buffer.from(JSON.stringify({ email: email(), password }));
    const rejected = await request.post("/api/v2/login/password")
      .set("X-Forwarded-Proto", "https").set("X-Forwarded-For", client.address)
      .set("Cookie", client.cookie).set("Origin", origin).set("X-CSRF-Token", client.csrf)
      .set("Content-Type", "application/json").set("Content-Encoding", "br")
      .send(brotliCompressSync(raw));
    expect(rejected.status).toBe(415);
    expect(rejected.body.error.code).toBe("UNSUPPORTED_ENCODING");
    const compressed = request.post("/api/v2/login/password")
      .set("X-Forwarded-Proto", "https").set("X-Forwarded-For", client.address)
      .set("Cookie", client.cookie).set("Origin", origin).set("X-CSRF-Token", client.csrf)
      .set("Content-Type", "application/json").set("Content-Encoding", "gzip");
    compressed.write(gzipSync(raw));
    const accepted = await compressed;
    expect(accepted.status).toBe(200);
  });
});
