(() => {
  "use strict";

  const form = document.getElementById("workflow-editor");
  const list = document.getElementById("workflow-steps");
  const template = document.getElementById("workflow-step-template");
  const project = document.getElementById("id_project");
  const definition = document.getElementById("id_definition");
  const preview = document.getElementById("workflow-preview");
  const initial = JSON.parse(document.getElementById("workflow-initial-definition").textContent);

  function field(card, name) {
    return card.querySelector(`[data-field="${name}"]`);
  }

  function setValue(card, name, value) {
    const element = field(card, name);
    if (element.type === "checkbox") element.checked = Boolean(value);
    else element.value = value == null ? "" : String(value);
  }

  function refresh(card) {
    const action = field(card, "action").value;
    const scope = field(card, "report_scope").value;
    const secretOperation = field(card, "secret_operation").value;
    const secretValueSource = field(card, "secret_value_source").value;
    for (const section of card.querySelectorAll("[data-action]")) {
      section.hidden = section.dataset.action !== action;
      for (const control of section.querySelectorAll("input, select")) control.disabled = section.hidden;
    }
    for (const section of card.querySelectorAll("[data-scope]")) {
      section.hidden = action !== "report" || section.dataset.scope !== scope;
      for (const control of section.querySelectorAll("input, select")) {
        control.disabled = section.hidden;
        control.required = !section.hidden;
      }
    }
    for (const section of card.querySelectorAll("[data-policy-scope]")) {
      section.hidden = action !== "evaluate_policy" || section.dataset.policyScope !== field(card, "policy_scope").value;
      for (const control of section.querySelectorAll("input, select")) {
        control.disabled = section.hidden;
        control.required = !section.hidden;
      }
    }
    for (const section of card.querySelectorAll("[data-secret-operation]")) {
      section.hidden = action !== "manage_secret" || section.dataset.secretOperation !== secretOperation;
      for (const control of section.querySelectorAll("input, select")) {
        control.disabled = section.hidden;
        control.required = !section.hidden;
      }
    }
    for (const section of card.querySelectorAll("[data-secret-value-source]")) {
      section.hidden = action !== "manage_secret"
        || secretOperation !== "set"
        || section.dataset.secretValueSource !== secretValueSource;
      for (const control of section.querySelectorAll("input, select")) {
        control.disabled = section.hidden;
        control.required = !section.hidden;
      }
    }
    field(card, "scan_asset").required = action === "scan";
    field(card, "provider").required = action === "sync_intelligence";
    field(card, "username").required = action === "create_user";
    field(card, "user_id").required = action === "set_user_active";
    field(card, "secret_provider").required = action === "manage_secret";
    field(card, "secret_name").required = action === "manage_secret";
    for (const select of card.querySelectorAll("select")) {
      for (const option of select.querySelectorAll("option[data-project]")) {
        option.hidden = option.dataset.project !== project.value;
        option.disabled = option.hidden;
      }
      if (select.selectedOptions[0]?.disabled) select.value = "";
    }
  }

  function renderPreview() {
    preview.replaceChildren();
    const cards = Array.from(list.children);
    if (!cards.length) {
      preview.textContent = "Añade un paso para visualizar el flujo.";
      return;
    }
    const actions = {
      scan: "Escanear activo",
      sync_intelligence: "Actualizar inteligencia",
      report: "Generar informe",
      create_user: "Crear usuario",
      set_user_active: "Activar o desactivar usuario",
      evaluate_policy: "Evaluar políticas",
      manage_secret: "Gestionar secreto",
    };
    for (const [index, card] of cards.entries()) {
      const step = document.createElement("article");
      step.className = "workflow-preview__step";
      const title = document.createElement("strong");
      title.textContent = `${index + 1}. ${field(card, "id").value.trim() || "(sin identificador)"}`;
      const action = document.createElement("p");
      action.textContent = actions[field(card, "action").value];
      const dependencies = document.createElement("p");
      const names = field(card, "depends_on").value.split(",").map((name) => name.trim()).filter(Boolean);
      dependencies.textContent = names.length ? `Después de: ${names.join(", ")}` : "Sin dependencias";
      step.append(title, action, dependencies);
      if (field(card, "action").value === "create_user") {
        const account = document.createElement("p");
        const role = field(card, "role").selectedOptions[0].textContent;
        account.textContent = `${field(card, "username").value.trim() || "(sin usuario)"} · ${role}`;
        step.append(account);
      }
      if (field(card, "action").value === "set_user_active") {
        const account = document.createElement("p");
        const target = field(card, "user_id").selectedOptions[0]?.textContent || "(cuenta no disponible)";
        account.textContent = `${field(card, "user_active").selectedOptions[0].textContent}: ${target}`;
        step.append(account);
      }
      if (field(card, "action").value === "manage_secret") {
        const detail = document.createElement("p");
        detail.textContent = `${field(card, "secret_operation").selectedOptions[0].textContent} · ${field(card, "secret_provider").selectedOptions[0]?.textContent || "(gestor no disponible)"} · ${field(card, "secret_name").value.trim() || "(sin nombre)"}`;
        step.append(detail);
      }
      const condition = field(card, "condition_step").value.trim();
      if (condition) {
        const detail = document.createElement("p");
        const status = field(card, "condition_status").value === "succeeded" ? "correcto" : "fallido";
        detail.textContent = `Si ${condition} termina ${status}`;
        step.append(detail);
      }
      preview.append(step);
    }
  }

  function addStep(step = {}) {
    const card = template.content.firstElementChild.cloneNode(true);
    setValue(card, "id", step.id || `paso_${list.children.length + 1}`);
    setValue(card, "action", step.action || "scan");
    setValue(card, "scan_asset", step.asset_id);
    setValue(card, "credential_secret_provider", step.credential_secret_provider);
    setValue(card, "credential_secret_name", step.credential_secret_name);
    setValue(card, "provider", step.action === "sync_intelligence" && step.provider == null ? "all" : step.provider);
    setValue(card, "username", step.username);
    setValue(card, "role", step.role || "standard");
    setValue(card, "user_id", step.user_id);
    setValue(card, "user_active", step.active === false ? "false" : "true");
    setValue(card, "secret_operation", step.operation || "set");
    setValue(card, "secret_provider", step.provider);
    setValue(card, "secret_name", step.name);
    setValue(card, "secret_input_key", step.input_key);
    setValue(card, "secret_value_source", step.environment_variable ? "environment" : "input");
    setValue(card, "secret_environment_variable", step.environment_variable);
    setValue(card, "secret_source_provider", step.source_provider || "environment");
    setValue(card, "secret_source_name", step.source_name);
    setValue(card, "secret_confirm_name", step.confirm_name);
    setValue(card, "policy_scope", step.scan_step ? "step" : "scan");
    setValue(card, "policy_scan", step.scan_id);
    setValue(card, "policy_step", step.scan_step);
    for (const option of card.querySelectorAll("[data-policy-fail]")) {
      option.checked = (step.fail_on || []).includes(option.dataset.policyFail);
    }
    setValue(card, "report_scope", step.scan_step ? "step" : step.scan_id ? "scan" : "asset");
    setValue(card, "report_asset", step.asset_id);
    setValue(card, "report_scan", step.scan_id);
    setValue(card, "report_step", step.scan_step);
    setValue(card, "format", step.format || "html");
    for (const name of ["include_packages", "include_evidence", "include_licenses",
      "include_project_metrics", "continue_on_error"]) setValue(card, name, step[name]);
    setValue(card, "depends_on", (step.depends_on || []).join(", "));
    setValue(card, "condition_step", step.condition?.step);
    setValue(card, "condition_status", step.condition?.status || "succeeded");
    setValue(card, "retries", step.retries || 0);
    card.addEventListener("change", () => {
      refresh(card);
      renderPreview();
    });
    card.addEventListener("input", renderPreview);
    card.querySelector("[data-remove-step]").addEventListener("click", () => {
      card.remove();
      renderPreview();
    });
    list.append(card);
    refresh(card);
    renderPreview();
  }

  project.addEventListener("change", () => {
    for (const card of list.children) refresh(card);
  });
  document.getElementById("add-workflow-step").addEventListener("click", () => addStep());
  form.addEventListener("submit", (event) => {
    if (!list.children.length) {
      event.preventDefault();
      alert("Añade al menos un paso.");
      return;
    }
    const steps = Array.from(list.children, (card) => {
      const value = (name) => field(card, name).value;
      const step = {
        id: value("id"),
        action: value("action"),
        depends_on: value("depends_on").split(",").map((item) => item.trim()).filter(Boolean),
        retries: Number(value("retries")),
        continue_on_error: field(card, "continue_on_error").checked,
      };
      if (value("condition_step").trim()) {
        step.condition = {step: value("condition_step").trim(), status: value("condition_status")};
      }
      if (step.action === "scan") {
        step.asset_id = Number(value("scan_asset"));
        if (value("credential_secret_provider")) {
          step.credential_secret_provider = value("credential_secret_provider");
          step.credential_secret_name = value("credential_secret_name");
        }
      }
      if (step.action === "sync_intelligence") step.provider = value("provider") === "all" ? null : value("provider");
      if (step.action === "create_user") {
        step.username = value("username");
        step.role = value("role");
      }
      if (step.action === "set_user_active") {
        step.user_id = Number(value("user_id"));
        step.active = value("user_active") === "true";
      }
      if (step.action === "manage_secret") {
        step.operation = value("secret_operation");
        step.provider = value("secret_provider");
        step.name = value("secret_name");
        if (step.operation === "set") {
          if (value("secret_value_source") === "input") step.input_key = value("secret_input_key");
          else step.environment_variable = value("secret_environment_variable");
        } else if (step.operation === "copy") {
          step.source_provider = value("secret_source_provider");
          step.source_name = value("secret_source_name");
        } else {
          step.confirm_name = value("secret_confirm_name");
        }
      }
      if (step.action === "evaluate_policy") {
        if (value("policy_scope") === "step") step.scan_step = value("policy_step").trim();
        else step.scan_id = Number(value("policy_scan"));
        step.fail_on = Array.from(card.querySelectorAll("[data-policy-fail]:checked"), (item) => item.dataset.policyFail);
      }
      if (step.action === "report") {
        const scope = value("report_scope");
        if (scope === "asset") step.asset_id = Number(value("report_asset"));
        if (scope === "scan") step.scan_id = Number(value("report_scan"));
        if (scope === "step") step.scan_step = value("report_step").trim();
        step.format = value("format");
        for (const name of ["include_packages", "include_evidence", "include_licenses",
          "include_project_metrics"]) step[name] = field(card, name).checked;
      }
      return step;
    });
    definition.value = JSON.stringify({steps});
  });
  for (const step of initial?.steps || []) addStep(step);
  if (!list.children.length) addStep();
  document.getElementById("save-workflow").disabled = false;
})();
