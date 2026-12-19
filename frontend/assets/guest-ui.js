import { api, patch, post } from "./api.js";
import { action, announce, app, badge, brand, el, field, form, link, sectionHeader } from "./dom.js";
import { confirmedMutation, dialog } from "./workspace.js";
import { servicePicker } from "./catalog-ui.js";

export async function guestRequestPage(content) {
  document.title = "Подать заявку · SentinelDesk";
  if (!content) {
    content = el("main", { className: "main help-page", id: "content" });
    app.replaceChildren(el("header", { className: "public-top" }, brand(), link("Войти", "/login", "secondary")), content);
  }
  const body = el("section", { className: "panel pad stack" }, el("p", { className: "muted" }, "Загрузка услуг…"));
  content.replaceChildren(sectionHeader("Подать заявку", "Укажите контактный адрес и опишите проблему."), body);
  try {
    const service = await servicePicker("/public/services");
    body.replaceChildren(form([
      field("Имя", "name", { required: true, minlength: 2, maxlength: 100, autocomplete: "name" }),
      field("Email", "email", { type: "email", required: true, maxlength: 254, autocomplete: "email" }),
      ...service,
      field("Описание проблемы", "description", { tag: "textarea", required: true, minlength: 5, maxlength: 2000, rows: 5 }),
      action("Отправить заявку"),
    ], async (data) => {
      const result = await post("/public/requests", data);
      body.replaceChildren(el("h2", {}, "Заявка отправлена"), el("p", {}, "Номер заявки " + result.id), badge(result.status));
      announce("Заявка отправлена");
    }));
  } catch (error) { body.replaceChildren(el("p", { className: "error", role: "alert" }, error.message)); }
}

const transitions = {
  NEW: [["IN_PROGRESS", "В работе"], ["REJECTED", "Отклонена"]],
  IN_PROGRESS: [["COMPLETED", "Выполнена"], ["REJECTED", "Отклонена"]],
};

export async function guestDetails(id, refresh) {
  const modal = dialog("Гостевая заявка");
  try {
    const endpoint = "/admin/guest-requests/" + encodeURIComponent(id);
    const item = await api(endpoint);
    modal.body.replaceChildren(
      el("h3", {}, item.name), el("p", {}, item.email), el("p", {}, item.service.name),
      el("p", { className: "body-text" }, item.description), el("p", {}, badge(item.status)));
    if (transitions[item.status]) modal.body.append(form([
        field("Новый статус", "status", { tag: "select", choices: transitions[item.status] }),
        action("Сохранить статус"),
      ], ({ status }) => confirmedMutation("Сохранить статус", async () => {
        await patch(endpoint, { status, version: item.version });
        modal.close(); announce("Статус изменён"); await refresh();
      }, modal)));
  } catch (error) { modal.body.replaceChildren(el("p", { className: "error", role: "alert" }, error.message)); }
}
