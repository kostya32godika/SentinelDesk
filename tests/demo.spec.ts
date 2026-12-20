import { randomUUID } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import { Secret, TOTP } from "otpauth";
import { connectDatabase } from "../backend/src/db.js";
import { readConfig } from "../backend/src/config.js";
import { hashPassword, makeRecovery } from "../backend/src/security.js";
import { createTotpVault } from "../backend/src/totp-vault.js";

const password = randomUUID();
const baseURL = process.env.PUBLIC_ORIGIN ?? "https://sentineldesk.localhost:9443";
const totp = (secret: string) => new TOTP({ secret: Secret.fromBase32(secret) }).generate();

async function removeBrowserFixtures(dbUrl: string, addresses: string[]) {
  const migration = process.env.MIGRATION_DATABASE_URL;
  if (!migration) return;
  const app = new URL(dbUrl);
  const maintenance = new URL(migration);
  if (app.host !== maintenance.host || app.pathname !== maintenance.pathname) {
    throw new Error("Browser fixture cleanup requires the migration URL of the same demo database.");
  }
  const instance = connectDatabase(migration, 2);
  try {
    await instance.$transaction(async (tx) => {
      const users = await tx.user.findMany({ where: { email: { in: addresses } }, select: { id: true } });
      if (!users.length) return;
      const ids = users.map((user) => user.id);
      const tickets = await tx.ticket.findMany({ where: { ownerId: { in: ids } }, select: { id: true } });
      const ticketIds = tickets.map(({ id }) => id);
      await tx.audit.deleteMany({ where: { actorId: { in: ids } } });
      await tx.comment.deleteMany({ where: { OR: [{ authorId: { in: ids } }, { ticketId: { in: ticketIds } }] } });
      await tx.statusEvent.deleteMany({ where: { OR: [{ actorId: { in: ids } }, { ticketId: { in: ticketIds } }] } });
      await tx.ticket.deleteMany({ where: { id: { in: ticketIds } } });
      await tx.session.deleteMany({ where: { OR: ids.map((id) => ({ sess: { path: ["auth", "userId"], equals: id } })) } });
      await tx.user.deleteMany({ where: { id: { in: ids } } });
    });
  } finally { await instance.$disconnect(); }
}

async function signup(page: Page, name: string, address: string) {
  await page.goto("/register");
  await page.getByLabel("Имя", { exact: true }).fill(name);
  await expect(page.getByLabel("Код приглашения")).toHaveCount(0);
  await page.getByLabel("Электронная почта").fill(address);
  await page.getByLabel("Пароль").fill(password);
  await page.getByRole("button", { name: "Настроить второй фактор" }).click();
  const secretNode = page.getByTestId("totp-secret");
  await expect(secretNode).toBeVisible();
  const secret = (await secretNode.textContent())!;
  await expect(page.getByRole("img", { name: "QR-код для приложения-аутентификатора" })).toHaveAttribute("src", /^data:image\/png/);
  await page.getByLabel("Код из приложения").fill(totp(secret));
  await page.getByRole("button", { name: "Подтвердить регистрацию" }).click();
  const codes = page.getByRole("list", { name: "Резервные коды" }).locator("code");
  await expect(codes).toHaveCount(8);
  const saved = await codes.first().textContent();
  await page.getByRole("button", { name: "Готово" }).click();
  await expect(page).toHaveURL(/\/tickets$/);
  return saved!;
}

async function signin(page: Page, address: string, code: string, method: "totp" | "recovery") {
  await page.goto("/login");
  await page.getByLabel("Электронная почта").fill(address);
  await page.getByLabel("Пароль").fill(password);
  await page.getByRole("button", { name: "Продолжить" }).click();
  await expect(page.getByRole("heading", { name: "Подтвердите вход" })).toBeVisible();
  await page.getByLabel("Способ подтверждения").selectOption(method);
  await page.getByLabel("Код подтверждения").fill(code);
  await page.getByRole("button", { name: "Войти", exact: true }).click();
  await expect(page).toHaveURL(/\/tickets$/);
}

const literalMarkup = 'Описание <em data-sentinel-canary="true">метка</em>';
async function createTicket(page: Page, subject: string) {
  await page.getByRole("button", { name: "Новая заявка" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Услуга").selectOption({ label: "Рабочее место" });
  await dialog.getByLabel("Тема").fill(subject);
  await dialog.getByLabel("Описание").fill(literalMarkup);
  await dialog.getByRole("button", { name: "Создать заявку" }).click();
  await expect(page.getByRole("heading", { name: subject, exact: true })).toBeVisible();
  await expect(page.getByText(literalMarkup, { exact: true })).toBeVisible();
  await expect(page.locator("[data-sentinel-canary]")).toHaveCount(0);
  await expect(page).toHaveTitle("Заявка · SentinelDesk");
}

test("Мои заявки · счётчики статусов на пустой и заполненной странице", async ({ page }) => {
  const url = process.env.MIGRATION_DATABASE_URL;
  if (!url || new URL(url).pathname !== "/sentineldesk_demo" || process.env.DEMO_MODE !== "true") {
    throw new Error("Provide an isolated demo database.");
  }
  const address = randomUUID() + "@browser.invalid";
  const db = connectDatabase(url, 2);
  const checkCounters = async (values: string[]) => {
    for (const width of [1366, 360]) {
      await page.setViewportSize({ width, height: 800 });
      const cards = page.locator(".stats .stat");
      await expect(cards.locator("span")).toHaveText(["Новая", "В работе", "Закрыта"]);
      await expect(cards.locator("strong")).toHaveText(values);
      for (const card of await cards.all()) await expect(card).toBeVisible();
      await expect(page.locator("body")).not.toContainText("[object HTMLDivElement]");
    }
  };
  try {
    await signup(page, "Демо Пользователь", address);
    await expect(page.getByText("Заявок по этим условиям пока нет.")).toBeVisible();
    await checkCounters(["0", "0", "0"]);
    const owner = await db.user.findUniqueOrThrow({ where: { email: address } });
    const service = await db.service.findFirstOrThrow({ where: { active: true } });
    const statuses = ["NEW", "IN_PROGRESS", "IN_PROGRESS", "CLOSED", "CLOSED", "CLOSED"] as const;
    await db.ticket.createMany({ data: statuses.map((status, i) => ({
      ownerId: owner.id, serviceId: service.id, status, subject: "Заявка " + (i + 1), description: "Проверка счётчиков",
    })) });
    await page.reload();
    await expect(page.getByText("Всего 6 · страница 1 из 1")).toBeVisible();
    await checkCounters(["1", "2", "3"]);
  } finally {
    await db.$disconnect();
    await removeBrowserFixtures(url, [address]);
  }
});

test("HTTPS · регистрация двух пользователей, ответ, закрытие и блокировка", async ({ browser }) => {
  const dbUrl = process.env.DATABASE_URL;
  const key = process.env.TOTP_KEY;
  if (!dbUrl || new URL(dbUrl).pathname !== "/sentineldesk_demo" || process.env.DEMO_MODE !== "true" || !key) {
    throw new Error("Run against the isolated demonstrator (DEMO_MODE=true, sentineldesk_demo).");
  }
  const setupUrl = process.env.MIGRATION_DATABASE_URL;
  if (!setupUrl || new URL(setupUrl).pathname !== "/sentineldesk_demo") throw new Error("Demo setup needs the migration role.");
  const db = connectDatabase(setupUrl, 2);
  const unique = randomUUID().slice(0, 7);
  const address = "author-" + unique + "@browser.invalid";
  const otherAddress = "other-" + unique + "@browser.invalid";
  const staffEmail = "staff-" + unique + "@browser.invalid";
  const secret = new Secret({ size: 20 }).base32;
  const recovery = makeRecovery(key);
  const id = randomUUID();
  const vault = createTotpVault(readConfig());
  try {
    await db.user.create({ data: {
      id, name: "Дежурный " + unique, email: staffEmail, role: "ADMIN", passwordHash: await hashPassword(password),
      totpCipher: vault.seal(secret, { slot: "account", id }), codes: { create: recovery.records },
    } });
  } finally { await db.$disconnect(); }
  const contexts = await Promise.all([1, 2, 3, 4].map(() => browser.newContext({ baseURL })));
  const [author, other, admin, visitor] = await Promise.all(contexts.map((context) => context.newPage()));
  const guestName = "Посетитель " + unique;
  const guestEmail = "guest-" + unique + "@browser.invalid";
  const remote: string[] = [];
  const errors: string[] = [];
  for (const page of [author, other, admin]) {
    page.on("request", (req) => { if (/^https?:/.test(req.url()) && new URL(req.url()).origin !== baseURL) remote.push(req.url()); });
    page.on("pageerror", (error) => errors.push(error.message));
  }
  try {
    await visitor.goto("/request");
    await expect(visitor.locator('link[rel="icon"]')).toHaveAttribute("href", /^data:image\/svg\+xml,/);
    await expect(visitor.getByLabel("Услуга")).toBeVisible();
    await expect(visitor.locator(".toolbar")).not.toContainText("false");
    await visitor.getByLabel("Имя", { exact: true }).fill(guestName);
    await visitor.getByLabel("Email", { exact: true }).fill(guestEmail);
    await visitor.getByLabel("Услуга").selectOption({ label: "Рабочее место" });
    await visitor.getByLabel("Описание проблемы").fill("Публичная заявка для приёмочного теста.");
    await visitor.getByRole("button", { name: "Отправить заявку" }).click();
    await expect(visitor.getByRole("heading", { name: "Заявка отправлена" })).toBeVisible();
    const saved = await signup(author, "Автор " + unique, address);
    await expect(author.getByText("Заявок по этим условиям пока нет.")).toBeVisible();
    await author.getByRole("link", { name: "Безопасность", exact: true }).click();
    await expect(author.getByRole("heading", { name: "Безопасность аккаунта" })).toBeVisible();
    await expect(author.getByText("Текущая сессия")).toBeVisible();
    await author.getByRole("link", { name: "Каталог услуг", exact: true }).click();
    const service = author.getByRole("article").filter({ has: author.getByRole("heading", { name: "Рабочее место", exact: true }) });
    await expect(service).toBeVisible();
    const catalogDb = connectDatabase(setupUrl, 2);
    const longName = "У".repeat(90) + unique;
    try {
      const fixture = await catalogDb.service.create({ data: { name: longName, description: "Проверка переноса" } });
      try {
        await author.setViewportSize({ width: 360, height: 800 });
        await author.reload();
        await expect(author.getByRole("heading", { name: longName })).toBeVisible();
        expect(await author.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);
      } finally {
        await catalogDb.service.delete({ where: { id: fixture.id } });
        await author.setViewportSize({ width: 1280, height: 720 });
      }
    } finally { await catalogDb.$disconnect(); }
    await service.getByRole("link", { name: "Создать заявку" }).click();
    const catalogDialog = author.getByRole("dialog");
    await expect(catalogDialog.getByLabel("Услуга").locator("option:checked")).toHaveText("Рабочее место");
    await catalogDialog.getByRole("button", { name: "Закрыть", exact: true }).click();
    await author.getByRole("button", { name: "Выйти" }).click();
    await expect(author).toHaveURL(/\/login$/);
    await signin(author, address, saved, "recovery");
    const subject = "Мерцание монитора " + unique;
    await createTicket(author, subject);
    const ticketUrl = author.url();
    await author.getByLabel("Комментарий").fill("Проверил кабель, проблема сохраняется.");
    await author.getByRole("button", { name: "Отправить комментарий" }).click();
    await expect(author.getByText("Проверил кабель, проблема сохраняется.")).toBeVisible();
    await author.reload();
    await expect(author.getByText("Проверил кабель, проблема сохраняется.")).toBeVisible();

    await signup(other, "Второй пользователь " + unique, otherAddress);
    await createTicket(other, "Своя заявка " + unique);
    await other.goto("/tickets");
    await expect(other.getByRole("link", { name: "Своя заявка " + unique })).toBeVisible();
    await expect(other.getByRole("link", { name: subject })).toHaveCount(0);
    await other.goto(ticketUrl);
    await expect(other.getByRole("heading", { name: "Заявка недоступна" })).toBeVisible();
    await other.goto("/admin");
    await expect(other.getByRole("heading", { name: "Доступ запрещён" })).toBeVisible();

    await signin(admin, staffEmail, totp(secret), "totp");
    await admin.getByRole("link", { name: "Администрирование" }).click();
    await admin.getByLabel("Поиск").fill(subject);
    await admin.getByRole("button", { name: "Найти" }).click();
    const row = admin.getByRole("row").filter({ hasText: subject });
    await row.getByRole("link", { name: subject }).click();
    await expect(admin.getByText(literalMarkup, { exact: true })).toBeVisible();
    await expect(admin.locator("[data-sentinel-canary]")).toHaveCount(0);
    await admin.getByLabel("Комментарий").fill("Поддержка подключила новый кабель.");
    await admin.getByRole("button", { name: "Отправить комментарий" }).click();
    const confirmation = admin.getByRole("dialog");
    await confirmation.getByLabel("Пароль").fill(password);
    await confirmation.getByLabel("Способ подтверждения").selectOption("recovery");
    await confirmation.getByLabel("Код подтверждения").fill(recovery.codes[0]);
    await confirmation.getByRole("button", { name: "Отправить комментарий" }).click();
    await expect(admin.getByText("Поддержка подключила новый кабель.")).toBeVisible();
    await admin.getByRole("link", { name: "К заявкам админки" }).click();
    await admin.getByLabel("Поиск").fill(subject);
    await admin.getByRole("button", { name: "Найти" }).click();
    for (const state of ["В работе", "Закрыта"]) {
      await row.getByRole("button", { name: "Изменить статус" }).click();
      await admin.getByRole("dialog").getByRole("button", { name: "Применить статус" }).click();
      await expect(row.getByText(state, { exact: true })).toBeVisible();
    }
    await author.getByRole("button", { name: "Обновить" }).click();
    await expect(author.getByText("Поддержка подключила новый кабель.")).toBeVisible();
    await expect(author.getByRole("heading", { name: "История статусов" })).toBeVisible();
    await expect(author.getByText("Закрыта", { exact: true })).toHaveCount(2);

    await admin.getByRole("button", { name: "Гостевые заявки" }).click();
    await admin.getByLabel("Поиск").fill(guestName);
    await admin.getByRole("button", { name: "Найти" }).click();
    const guestRow = admin.getByRole("row").filter({ hasText: guestName });
    await guestRow.getByRole("button", { name: "Открыть заявку" }).click();
    await expect(admin.getByRole("dialog").getByText(guestEmail)).toBeVisible();
    await admin.getByRole("dialog").getByRole("button", { name: "Сохранить статус" }).click();
    await expect(guestRow.getByText("В работе", { exact: true })).toBeVisible();
    await admin.reload();
    await admin.getByRole("button", { name: "Гостевые заявки" }).click();
    await admin.getByLabel("Поиск").fill(guestName);
    await admin.getByRole("button", { name: "Найти" }).click();
    await expect(guestRow.getByText("В работе", { exact: true })).toBeVisible();
    await guestRow.getByRole("button", { name: "Открыть заявку" }).click();
    await admin.getByRole("dialog").getByLabel("Новый статус").selectOption("COMPLETED");
    await admin.getByRole("dialog").getByRole("button", { name: "Сохранить статус" }).click();
    await expect(guestRow.getByText("Выполнена", { exact: true })).toBeVisible();
    await guestRow.getByRole("button", { name: "Открыть заявку" }).click();
    const completed = admin.getByRole("dialog");
    await expect(completed.getByText("Выполнена", { exact: true })).toBeVisible();
    await expect(completed).not.toContainText("undefined");
    await completed.getByRole("button", { name: "Закрыть", exact: true }).click();

    await admin.getByRole("button", { name: "Пользователи", exact: true }).click();
    await admin.getByLabel("Поиск").fill(address);
    await admin.getByRole("button", { name: "Найти" }).click();
    const account = admin.getByRole("row").filter({ hasText: address });
    await account.getByRole("button", { name: "Заблокировать" }).click();
    const confirm = admin.getByRole("dialog");

    await confirm.getByRole("button", { name: "Заблокировать", exact: true }).click();
    await expect(account.getByText("Заблокирован", { exact: true })).toBeVisible();
    const rejected = author.waitForResponse((response) => response.url().includes("/api/tickets/") && response.status() === 401);
    await author.getByRole("button", { name: "Обновить", exact: true }).click();
    await rejected;
    await expect(author.getByRole("heading", { name: "Сессия завершена" })).toBeVisible();
    await admin.getByRole("button", { name: "Журнал", exact: true }).click();
    await expect(admin.getByText("Блокировка", { exact: true }).first()).toBeVisible();
    expect(remote).toEqual([]);
    expect(errors).toEqual([]);
  } finally {
    await Promise.all(contexts.map((context) => context.close()));
    const maintenance = connectDatabase(setupUrl, 2);
    try { await maintenance.guestRequest.deleteMany({ where: { name: guestName, email: guestEmail } }); }
    finally { await maintenance.$disconnect(); }
    await removeBrowserFixtures(dbUrl, [address, otherAddress, staffEmail]);
  }
});

test("справка открывается без входа, а каталог и безопасность требуют сессию", async ({ page }) => {
  await page.goto("/login");
  await page.getByRole("link", { name: "Помощь со входом" }).click();
  await expect(page.getByRole("heading", { name: "Помощь со входом" })).toBeVisible();
  await page.getByText("Телефон с аутентификатором недоступен", { exact: true }).click();
  await expect(page.getByText(/Войдите с одним из сохранённых кодов/)).toBeVisible();
  for (const endpoint of ["/services", "/security"]) {
    await page.goto(endpoint);
    await expect(page.getByRole("heading", { name: "Требуется вход" })).toBeVisible();
  }
});

test("ответы Nginx и API содержат заголовки, ограниченный JSON и номер запроса", async ({ page }) => {
  const screen = (await page.goto("/login"))!;
  expect(screen.status()).toBe(200);
  expect((await screen.allHeaders())["content-security-policy"]).toContain("frame-ancestors 'none'");
  const session = (await page.goto("/api/session"))!;
  expect((await session.allHeaders())["cache-control"]).toBe("no-store");
  expect((await session.allHeaders())["set-cookie"]).toMatch(/HttpOnly; Secure; SameSite=Strict/);
  expect(Object.keys(await session.json()).sort()).toEqual(["csrfToken", "recent", "stage", "user"]);
  const restricted = (await page.goto("/api/tickets"))!;
  expect(restricted.status()).toBe(401);
  const { error } = await restricted.json();
  expect(Object.keys(error).sort()).toEqual(["code", "message", "requestId"]);
  expect(error.requestId).toBe((await restricted.allHeaders())["x-request-id"]);
  const missing = (await page.goto("/api/ready"))!;
  expect(missing.status()).toBe(404);
  expect((await missing.json()).error).toMatchObject({
    code: "NOT_FOUND", requestId: (await missing.allHeaders())["x-request-id"],
  });
  const invalid = (await page.goto("/api/%00"))!;
  expect(invalid.status()).toBe(400);
  expect((await invalid.json()).error).toMatchObject({
    code: "INVALID_REQUEST", requestId: (await invalid.allHeaders())["x-request-id"],
  });
  for (const response of [screen, session, restricted, missing, invalid]) {
    const headers = await response.allHeaders();
    expect(headers["content-security-policy"]).toContain("default-src 'none'");
    expect(headers["content-security-policy"]).toContain("object-src 'none'");
    expect(headers["content-security-policy"]).not.toMatch(/unsafe-(inline|eval)/);
    expect(headers["strict-transport-security"]).toBe("max-age=31536000");
    expect(headers["cross-origin-opener-policy"]).toBe("same-origin");
    expect(headers["cross-origin-resource-policy"]).toBe("same-origin");
    expect(headers["x-frame-options"]).toBe("DENY");
    expect(headers["x-powered-by"]).toBeUndefined();
    const names = (await response.headersArray()).map((header) => header.name.toLowerCase());
    expect(names.filter((name) => name === "content-security-policy")).toHaveLength(1);
    expect(names.filter((name) => name === "cache-control")).toHaveLength(1);
  }
});

test("публичная форма позволяет выбрать услугу за пределами первой страницы", async ({ page }) => {
  const url = process.env.MIGRATION_DATABASE_URL;
  if (!url || new URL(url).pathname !== "/sentineldesk_demo" || process.env.DEMO_MODE !== "true") {
    throw new Error("Provide an isolated demo database.");
  }
  const maintenance = connectDatabase(url, 2);
  const marker = randomUUID();
  const fixtures = Array.from({ length: 22 }, (_, index) => ({
    id: randomUUID(), active: true, name: "А " + marker + " " + String(index).padStart(2, "0"), description: "Демо",
  }));
  try {
    await maintenance.service.createMany({ data: fixtures });
    await page.goto("/request");
    const select = page.getByLabel("Услуга");
    await expect(select.locator("option")).toHaveCount(21);
    await expect(page.locator(".toolbar")).not.toContainText("false");
    await page.getByRole("button", { name: "Следующие услуги" }).click();
    await select.selectOption({ label: fixtures[21].name });
    await page.getByRole("button", { name: "Предыдущие услуги" }).click();
    await expect(page.getByRole("button", { name: "Предыдущие услуги" })).toHaveCount(0);
    await expect(select).toHaveValue(fixtures[21].id);
  } finally {
    try { await maintenance.service.deleteMany({ where: { id: { in: fixtures.map(({ id }) => id) } } }); }
    finally { await maintenance.$disconnect(); }
  }
});

test("пароль не обрезается в форме регистрации и меняется только с MFA", async ({ page }) => {
  const url = process.env.MIGRATION_DATABASE_URL;
  if (!url || new URL(url).pathname !== "/sentineldesk_demo" || process.env.DEMO_MODE !== "true") {
    throw new Error("Provide an isolated demo database.");
  }
  const address = randomUUID() + "@browser.invalid";
  try {
    await page.goto("/register");
    const field = page.getByLabel("Пароль", { exact: true });
    await field.fill("x".repeat(129));
    await expect(field).toHaveValue("x".repeat(129));
    expect(await field.evaluate((input: HTMLInputElement) => input.validity.valid)).toBe(false);
    await field.fill("🔑".repeat(128));
    expect(await field.evaluate((input: HTMLInputElement) => input.validity.valid)).toBe(true);
    const code = await signup(page, "Проверка пароля", address);
    await page.goto("/security");
    await page.getByText("Сменить пароль", { exact: true }).click();
    const panel = page.locator("details[open]").filter({ hasText: "Сменить пароль" });
    await panel.getByLabel("Пароль", { exact: true }).fill(password);
    await panel.getByLabel("Способ подтверждения").selectOption("recovery");
    await panel.getByLabel("Код подтверждения").fill(code);
    await panel.getByLabel("Новый пароль").fill("X9-#n8.Ax5Qz");
    await panel.getByRole("button", { name: "Сохранить новый пароль" }).click();
    await expect(panel.getByText("Пароль изменён.")).toBeVisible();
  } finally { await removeBrowserFixtures(url, [address]); }
});
