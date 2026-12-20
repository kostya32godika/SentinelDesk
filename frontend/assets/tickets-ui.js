import { api, post } from "./api.js";
import { action, badge, button, date, el, field, form, link, path, sectionHeader, statusNames } from "./dom.js";
import { confirmedMutation, dialog, listing, paging } from "./workspace.js";
import { servicePicker } from "./catalog-ui.js";

export function ticketsPage(content) {
  document.title = "Мои заявки · SentinelDesk";
  const totals = el("div", { className: "stats" });
  const listingView = listing({
    endpoint: "/tickets", headings: ["Тема", "Услуга", "Статус", "Обновлена"],
    hint: "Поиск по теме, описанию или услуге", withStatus: true, empty: "Заявок по этим условиям пока нет.",
    row: (item) => [link(item.subject, "/tickets/" + item.id), item.service.name, badge(item.status), date(item.updatedAt)],
    stats: (counts) => totals.replaceChildren(...Object.entries(statusNames).map(([status, title]) =>
      el("div", { className: "panel stat" }, el("span", {}, title), el("strong", {}, counts[status])))),
  });
  content.replaceChildren(sectionHeader("Мои заявки", "Создавайте заявки и следите за ответами поддержки.",
    button("＋ Новая заявка", "primary", () => void newTicket())), totals, listingView.target);
  void listingView.load();
  const selectedService = new URLSearchParams(location.search).get("service");
  if (selectedService) void newTicket(selectedService);
}

async function newTicket(preselected) {
  const modal = dialog("Новая заявка");
  try {
    const service = await servicePicker("/services", preselected);
    modal.body.append(form([
      ...service,
      field("Тема", "subject", { required: true, minlength: 3, maxlength: 140 }),
      field("Описание", "description", { tag: "textarea", required: true, minlength: 5, maxlength: 4000, rows: 5 }),
      action("Создать заявку"),
    ], async (values) => { const result = await post("/tickets", values); location.assign("/tickets/" + result.id); }));
  } catch (error) { modal.body.append(el("p", { className: "error", role: "alert" }, error.message)); }
}

export async function ticketPage(content, user) {
  const id = path.split("/").at(-1);
  const back = user.role === "ADMIN" && new URLSearchParams(location.search).get("from") === "admin";
  const backlink = () => link(back ? "← К заявкам админки" : "← К моим заявкам", back ? "/admin" : "/tickets", "back-link");
  content.replaceChildren(backlink(), el("p", { className: "muted" }, "Загрузка заявки…"));
  async function load(page = 1) {
    try {
      const { ticket, comments, history, commentsTotal } = await api("/tickets/" + id + "?commentsPage=" + page);
      document.title = "Заявка · SentinelDesk";
      const message = form([
        field("Комментарий", "body", { tag: "textarea", required: true, maxlength: 2000, rows: 3 }),
        action("Отправить комментарий"),
      ], (values) => confirmedMutation("Отправить комментарий", async () => {
        await post("/tickets/" + id + "/comments", values); await load();
      }));
      const commentList = comments.length ? el("ul", { className: "thread" }, comments.map((entry) => el("li", {},
        el("header", {}, el("strong", {}, entry.author.name), el("time", { datetime: entry.createdAt }, date(entry.createdAt))),
        el("p", { className: "body-text" }, entry.body)))) : el("p", { className: "muted" }, "Комментариев пока нет.");
      const meta = [
        ["Услуга", ticket.service.name], ["Автор", ticket.owner.name],
        ["Создана", date(ticket.createdAt)], ["Обновлена", date(ticket.updatedAt)],
      ];
      const update = button("Обновить", "secondary", () => void load(page));
      const historyList = el("ol", { className: "thread" }, history.map((entry) => el("li", {},
        el("header", {}, badge(entry.to), el("time", { datetime: entry.createdAt }, date(entry.createdAt))),
        el("p", { className: "muted small" }, entry.actor.name))));
      content.replaceChildren(backlink(), sectionHeader(ticket.subject, "Заявка " + ticket.id.slice(0, 8).toUpperCase(), update),
        el("div", { className: "columns" },
          el("div", { className: "stack" },
            el("section", { className: "panel pad stack" }, el("h2", {}, "Описание"), el("p", { className: "body-text" }, ticket.description)),
            el("section", { className: "panel pad stack" }, el("h2", {}, "Комментарии"), commentList,
              commentsTotal > 30 && paging({ total: commentsTotal, page, pageSize: 30 }, load), message)),
          el("aside", { className: "stack" },
            el("section", { className: "panel pad stack" }, el("h2", {}, "Сведения"), el("div", {}, badge(ticket.status)),
              el("dl", { className: "meta" }, meta.map(([key, value]) => el("div", {}, el("dt", {}, key), el("dd", {}, value))))),
            el("section", { className: "panel pad stack" }, el("h2", {}, "История статусов"), historyList))));
    } catch (error) {
      if (error.code !== "AUTH_REQUIRED") content.replaceChildren(backlink(),
        sectionHeader("Заявка недоступна", "Проверьте ссылку или вернитесь к списку."),
        el("p", { className: "error", role: "alert" }, error.message));
    }
  }
  await load();
}
