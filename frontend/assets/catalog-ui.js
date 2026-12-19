import { api } from "./api.js";
import { button, el, field } from "./dom.js";

export async function catalogPages(endpoint, render) {
  const controls = el("div", { className: "toolbar" });
  const issue = el("p", { className: "error", role: "alert", hidden: true });
  const loadPage = (page) => api(endpoint + "?page=" + page);
  const first = await loadPage(1);
  function show(data) {
    const go = async (page) => {
      Array.from(controls.querySelectorAll("button")).forEach((item) => { item.disabled = true; });
      issue.hidden = true;
      try { show(await loadPage(page)); }
      catch (error) {
        issue.textContent = error.message;
        issue.hidden = false;
        Array.from(controls.querySelectorAll("button")).forEach((item) => { item.disabled = false; });
      }
    };
    render(data);
    controls.hidden = data.page <= 1 && !data.hasMore;
    controls.replaceChildren();
    if (data.page > 1) controls.append(button("Предыдущие услуги", "secondary", () => void go(data.page - 1)));
    if (data.hasMore) controls.append(button("Следующие услуги", "secondary", () => void go(data.page + 1)));
    controls.append(issue);
  }
  show(first);
  return controls;
}

export async function servicePicker(endpoint, preselected) {
  const input = field("Услуга", "serviceId", { tag: "select", required: true });
  const select = input.querySelector("select");
  const description = el("p", { className: "muted small" });
  let visible = [];
  const validId = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i;
  let selected = validId.test(preselected ?? "") ? (await api(endpoint + "?id=" + encodeURIComponent(preselected))).items[0] : undefined;
  select.addEventListener("change", () => {
    selected = visible.find(({ id }) => id === select.value);
    description.textContent = selected?.description ?? "";
  });
  const controls = await catalogPages(endpoint, ({ items, page, hasMore }) => {
    selected ??= page === 1 && !hasMore && items.length === 1 ? items[0] : undefined;
    visible = selected && !items.some(({ id }) => id === selected.id) ? [selected, ...items] : items;
    select.replaceChildren(el("option", { value: "" }, "Выберите услугу"),
      ...visible.map((item) => el("option", { value: item.id }, item.name)));
    select.value = selected?.id ?? "";
    description.textContent = selected?.description ?? (visible.length ? "" : "На этой странице нет активных услуг.");
  });
  return [input, controls, description];
}
