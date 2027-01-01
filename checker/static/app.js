(function () {
  "use strict";

  var STATUS_LABELS = { queued: "В очереди", running: "Выполняется", done: "Готово", error: "Ошибка" };
  var CHECK_STATUS = { pass: "Пройдено", fail: "Замечание", warn: "Предупреждение", manual: "Вручную", error: "Ошибка проверки" };
  var SEVERITY_LABELS = { critical: "критично", high: "высокий", medium: "средний", low: "низкий", info: "информация" };
  var SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

  function byId(id) {
    return document.getElementById(id);
  }

  function setText(id, text) {
    var node = byId(id);
    if (node) {
      node.textContent = text == null ? "" : String(text);
    }
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function clear(node) {
    if (!node) {
      return;
    }
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function show(node, visible) {
    if (node) {
      node.hidden = !visible;
    }
  }

  async function api(path, options) {
    var opts = options || {};
    var response = await fetch(path, {
      method: opts.method || "GET",
      credentials: "same-origin",
      cache: "no-store",
      headers: opts.headers || {},
      body: opts.body
    });
    var text = await response.text();
    var data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch (err) {
        data = null;
      }
    }
    if (!response.ok) {
      var message = data && typeof data.error === "string" ? data.error : "Ошибка сервера (" + response.status + ")";
      var error = new Error(message);
      error.status = response.status;
      throw error;
    }
    return data;
  }

  function formatDate(value) {
    if (!value) {
      return "—";
    }
    return String(value).replace("T", " ").replace(/Z$/, "");
  }

  function formatDuration(ms) {
    var value = Number(ms);
    if (!isFinite(value) || value < 0) {
      return "—";
    }
    if (value < 1000) {
      return Math.round(value) + " мс";
    }
    return (value / 1000).toFixed(1) + " с";
  }

  function modeLabel(item) {
    if (item.active) {
      return "Активные";
    }
    return "Пассивные";
  }

  function statusBadgeClass(status) {
    if (status === "done") {
      return "ok";
    }
    if (status === "error") {
      return "fail";
    }
    return "info";
  }

  function levelBadgeClass(level) {
    return level === "Growth" ? "warn" : "info";
  }

  function levelLabel(level) {
    return level === "MVP" || level === "Growth" ? "[" + level + "]" : "";
  }

  function shortResult(summary) {
    if (!summary) {
      return "—";
    }
    return "✓ " + (summary.pass || 0) + " · ✗ " + (summary.fail || 0) + " · ! " + (summary.warn || 0);
  }

  // ------------------------------------------------------------------ index

  async function loadMeta() {
    var line = byId("meta-line");
    try {
      var meta = await api("/api/meta");
      var checklist = meta.checklist || {};
      var limits = meta.limits || {};
      if (line) {
        var levels = checklist.levels || {};
        line.textContent =
          "Чек-лист v" + checklist.version + " · разделов: " + checklist.sections +
          " · пунктов: " + checklist.items +
          " (MVP: " + (levels.MVP || 0) + ", Growth: " + (levels.Growth || 0) + ")" +
          " · таймаут " + limits.timeout_min + "–" + limits.timeout_max +
          " с · очередь: " + limits.max_pending_jobs + " · параллельных проверок: " + limits.max_workers;
      }
      var disclaimer = byId("meta-disclaimer");
      if (disclaimer && meta.disclaimer) {
        disclaimer.textContent =
          "Сервис работает только на этом компьютере и не заменяет аудит и сертификацию. " +
          meta.disclaimer +
          " Отчёты содержат данные проверяемого сайта — не публикуйте их без согласия владельца.";
      }
    } catch (err) {
      if (line) {
        line.textContent = "Не удалось загрузить сведения о сервисе: " + err.message;
      }
    }
  }

  function reportLink(id, kind, label) {
    var link = el("a", null, label);
    link.href = "/api/audits/" + encodeURIComponent(id) + "/report." + kind;
    return link;
  }

  function renderHistory(audits) {
    var table = byId("audits-table");
    var empty = byId("history-empty");
    var body = byId("audits-body");
    if (!body) {
      return;
    }
    clear(body);
    if (!audits || audits.length === 0) {
      show(table, false);
      show(empty, true);
      return;
    }
    show(empty, false);
    show(table, true);
    audits.forEach(function (item) {
      var row = el("tr");

      row.appendChild(el("td", "nowrap", formatDate(item.created_at)));

      var targetCell = el("td", "break");
      var link = el("a", null, item.target_url || "(без URL)");
      link.href = "/audits/" + encodeURIComponent(item.id);
      targetCell.appendChild(link);
      targetCell.appendChild(el("div", "muted small mono", item.id));
      row.appendChild(targetCell);

      row.appendChild(el("td", "nowrap", modeLabel(item)));

      var statusCell = el("td");
      statusCell.appendChild(el("span", "badge " + statusBadgeClass(item.status), STATUS_LABELS[item.status] || item.status));
      if (item.status === "queued" || item.status === "running") {
        statusCell.appendChild(el("div", "muted small", (item.progress || 0) + "% — " + (item.progress_label || "")));
      }
      if (item.status === "error" && item.error) {
        statusCell.appendChild(el("div", "muted small break", item.error));
      }
      row.appendChild(statusCell);

      row.appendChild(el("td", "break", shortResult(item.summary)));

      var reportCell = el("td", "nowrap");
      if (item.status === "done") {
        reportCell.appendChild(reportLink(item.id, "md", "Markdown"));
        reportCell.appendChild(el("span", "muted", " · "));
        reportCell.appendChild(reportLink(item.id, "json", "JSON"));
      } else {
        reportCell.appendChild(el("span", "muted", "—"));
      }
      row.appendChild(reportCell);

      body.appendChild(row);
    });
  }

  async function loadHistory() {
    var status = byId("form-status");
    try {
      var data = await api("/api/audits?limit=50");
      renderHistory(data && data.audits ? data.audits : []);
    } catch (err) {
      if (status) {
        status.textContent = "Не удалось загрузить список проверок: " + err.message;
        status.className = "status-line error";
      }
    }
  }

  function initIndex() {
    var form = byId("audit-form");
    var active = byId("active");
    var authorized = byId("authorized");
    var submit = byId("submit-btn");
    var status = byId("form-status");
    var refresh = byId("refresh-btn");

    function syncAuthorization() {
      if (!active || !authorized) {
        return;
      }
      authorized.disabled = !active.checked;
      if (!active.checked) {
        authorized.checked = false;
      }
    }

    if (active) {
      active.addEventListener("change", syncAuthorization);
      syncAuthorization();
    }
    if (refresh) {
      refresh.addEventListener("click", loadHistory);
    }

    if (form) {
      form.addEventListener("submit", async function (event) {
        event.preventDefault();
        if (status) {
          status.textContent = "";
          status.className = "status-line";
        }
        var urlInput = byId("url");
        var sourceInput = byId("source_dir");
        var timeoutInput = byId("timeout");
        var rawUrl = urlInput ? urlInput.value.trim() : "";
        if (!rawUrl) {
          if (status) {
            status.textContent = "Укажите URL сайта.";
            status.className = "status-line error";
          }
          if (urlInput) {
            urlInput.focus();
          }
          return;
        }
        var timeoutValue = timeoutInput ? Number(timeoutInput.value) : 8;
        if (!isFinite(timeoutValue) || timeoutValue < 3 || timeoutValue > 30) {
          if (status) {
            status.textContent = "Таймаут должен быть числом от 3 до 30 секунд.";
            status.className = "status-line error";
          }
          return;
        }
        var payload = {
          url: rawUrl,
          timeout: timeoutValue,
          active: !!(active && active.checked),
          authorized: !!(authorized && authorized.checked)
        };
        var sourceValue = sourceInput ? sourceInput.value.trim() : "";
        if (sourceValue) {
          payload.source_dir = sourceValue;
        }
        if (payload.active && !payload.authorized) {
          if (status) {
            status.textContent = "Активные проверки требуют подтверждения права на проверку сайта.";
            status.className = "status-line error";
          }
          return;
        }
        if (submit) {
          submit.disabled = true;
        }
        if (status) {
          status.textContent = "Отправка задания…";
          status.className = "status-line";
        }
        try {
          var created = await api("/api/audits", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "Accept": "application/json",
              "X-Requested-With": "saas-checker"
            },
            body: JSON.stringify(payload)
          });
          if (status) {
            status.textContent = "Задание создано, открываю страницу аудита…";
          }
          window.location.assign("/audits/" + encodeURIComponent(created.id));
        } catch (err) {
          if (status) {
            status.textContent = err.message || "Не удалось создать задание.";
            status.className = "status-line error";
          }
          if (submit) {
            submit.disabled = false;
          }
        }
      });
    }

    loadMeta();
    loadHistory();
    window.setInterval(function () {
      if (!document.hidden) {
        loadHistory();
      }
    }, 5000);
  }

  // ------------------------------------------------------------------ audit

  function addDefinition(list, term, value) {
    list.appendChild(el("dt", null, term));
    list.appendChild(el("dd", null, value === undefined || value === null || value === "" ? "—" : value));
  }

  function findingNode(check) {
    var status = check.status || "error";
    var article = el("article", "finding " + (status === "fail" ? "fail" : status === "warn" ? "warn" : "error"));
    var head = el("div", "finding-head");
    var statusClass = status === "warn" ? "warn" : status === "fail" ? "fail" : "info";
    head.appendChild(el("span", "badge " + statusClass, CHECK_STATUS[status] || status));
    if (check.severity) {
      head.appendChild(el("span", "badge", SEVERITY_LABELS[check.severity] || check.severity));
    }
    if (check.item_level) {
      head.appendChild(el("span", "badge " + levelBadgeClass(check.item_level), levelLabel(check.item_level)));
    }
    article.appendChild(head);
    article.appendChild(el("h3", null, check.title || check.id || "Проверка"));
    if (check.id) {
      article.appendChild(el("p", "finding-id mono", check.id));
    }
    var dl = el("dl");
    var sectionText = (check.section != null ? check.section + ". " : "") + (check.section_title || "");
    addDefinition(dl, "Раздел", sectionText);
    if (check.item_id || check.item_text) {
      var itemText = check.item_id || "";
      if (check.item_text) {
        itemText += (itemText ? " — " : "") + check.item_text;
      }
      addDefinition(dl, "Пункт чек-листа", itemText);
    } else if (status === "fail" || status === "warn") {
      addDefinition(dl, "Пункт чек-листа", "не сопоставлен — проверить вручную");
    }
    addDefinition(dl, "Доказательство", check.evidence || "нет данных");
    if (check.recommendation) {
      addDefinition(dl, "Рекомендация", check.recommendation);
    }
    if (check.reference) {
      addDefinition(dl, "Ссылка", check.reference);
    }
    article.appendChild(dl);
    var remediation = Array.isArray(check.remediation) ? check.remediation : [];
    if (remediation.length > 0) {
      var remBox = el("div", "remediation");
      remBox.appendChild(el("h4", "remediation-title", "Варианты исправления"));
      var remList = el("ol", "remediation-list");
      remediation.forEach(function (option) {
        var li = el("li");
        li.appendChild(el("strong", null, (option && option.title) || "Вариант"));
        li.appendChild(document.createTextNode(". "));
        li.appendChild(el("span", null, (option && option.how) || ""));
        remList.appendChild(li);
      });
      remBox.appendChild(remList);
      article.appendChild(remBox);
    }
    return article;
  }

  function renderFindings(checks) {
    var card = byId("findings-card");
    var list = byId("findings-list");
    var empty = byId("findings-empty");
    var count = byId("findings-count");
    if (!card || !list) {
      return;
    }
    clear(list);
    var findings = checks.filter(function (c) {
      return c.status === "fail" || c.status === "warn";
    });
    findings.sort(function (a, b) {
      var ra = SEVERITY_ORDER.indexOf(a.severity);
      var rb = SEVERITY_ORDER.indexOf(b.severity);
      if (ra === -1) { ra = SEVERITY_ORDER.length; }
      if (rb === -1) { rb = SEVERITY_ORDER.length; }
      if (ra !== rb) { return ra - rb; }
      return String(a.id || "").localeCompare(String(b.id || ""));
    });
    if (count) {
      count.textContent = String(findings.length);
    }
    show(empty, findings.length === 0);
    findings.forEach(function (check) {
      list.appendChild(findingNode(check));
    });
    show(card, true);
  }

  function renderErrors(checks) {
    var card = byId("errors-card");
    var list = byId("errors-list");
    if (!card || !list) {
      return;
    }
    clear(list);
    var errors = checks.filter(function (c) {
      return c.status === "error";
    });
    errors.forEach(function (check) {
      list.appendChild(findingNode(check));
    });
    show(card, errors.length > 0);
  }

  function renderManual(checks) {
    var card = byId("manual-card");
    var list = byId("manual-list");
    if (!card || !list) {
      return;
    }
    clear(list);
    var manual = checks.filter(function (c) {
      return c.status === "manual";
    });
    manual.forEach(function (check) {
      var item = el("li");
      var line = el("div");
      if (check.id) {
        line.appendChild(el("code", null, check.id));
        line.appendChild(document.createTextNode(" "));
      }
      line.appendChild(el("span", "badge info", "вручную"));
      line.appendChild(document.createTextNode(" "));
      if (check.item_level) {
        line.appendChild(el("span", "badge " + levelBadgeClass(check.item_level), levelLabel(check.item_level)));
        line.appendChild(document.createTextNode(" "));
      }
      var title = check.title || "";
      if (check.item_id) {
        title += " · " + check.item_id;
      }
      line.appendChild(el("span", "manual-title", title));
      item.appendChild(line);
      if (check.item_text) {
        item.appendChild(el("div", "manual-evidence", "Пункт: " + check.item_text));
      }
      if (check.manual_reason) {
        item.appendChild(el("div", "manual-reason", "Почему вручную: " + check.manual_reason));
      }
      if (check.evidence) {
        item.appendChild(el("div", "manual-evidence", check.evidence));
      }
      if (check.recommendation) {
        item.appendChild(el("div", "manual-rec", "Что сделать сейчас: " + check.recommendation));
      }
      var automation = Array.isArray(check.automation) ? check.automation : [];
      if (automation.length > 0) {
        var autoBox = el("div", "manual-automation");
        autoBox.appendChild(el("div", "manual-automation-title", "Как автоматизировать:"));
        var autoList = el("ol", "manual-automation-list");
        automation.forEach(function (option) {
          var li = el("li");
          li.appendChild(el("strong", null, (option && option.title) || "Вариант"));
          li.appendChild(document.createTextNode(". "));
          li.appendChild(el("span", null, (option && option.how) || ""));
          autoList.appendChild(li);
        });
        autoBox.appendChild(autoList);
        item.appendChild(autoBox);
      }
      list.appendChild(item);
    });
    show(card, manual.length > 0);
  }

  function renderPassed(checks) {
    var card = byId("passed-card");
    var body = byId("passed-body");
    var count = byId("passed-count");
    if (!card || !body) {
      return;
    }
    clear(body);
    var passed = checks.filter(function (c) {
      return c.status === "pass";
    });
    passed.forEach(function (check) {
      var row = el("tr");
      var idCell = el("td", "nowrap");
      idCell.appendChild(el("code", null, check.id || ""));
      row.appendChild(idCell);
      row.appendChild(el("td", null, (check.section != null ? check.section + ". " : "") + (check.section_title || "")));
      row.appendChild(el("td", null, check.title || ""));
      row.appendChild(el("td", "break", check.evidence || ""));
      body.appendChild(row);
    });
    if (count) {
      count.textContent = String(passed.length);
    }
    show(card, passed.length > 0);
  }

  function renderCoverage(result) {
    var card = byId("coverage-card");
    var summaryNode = byId("coverage-summary");
    var details = byId("coverage-details");
    var coverage = result.coverage || {};
    if (!card || !summaryNode || !details) {
      return;
    }
    clear(details);
    summaryNode.textContent =
      "Сопоставлено с проверками или ручными результатами: " + (coverage.items_referenced || 0) +
      " из " + (coverage.items_total || 0) + " пунктов (" + (coverage.items_covered_pct || 0) + "%). " +
      "Автоматически оценено пунктов: " + (coverage.items_automated || 0) + ". " +
      "Осталось для ручной проверки: " + (coverage.manual_items_remaining || 0) + ". " +
      "Разделов с автоматическими результатами: " + (coverage.sections_automated_count || 0) +
      " из " + (coverage.sections_total || 0) + ".";

    var levelsCoverage = coverage.levels || {};
    var levelParts = [];
    ["MVP", "Growth"].forEach(function (key) {
      var stats = levelsCoverage[key];
      if (!stats || !stats.items_total) {
        return;
      }
      levelParts.push(
        "[" + key + "] — сопоставлено " + (stats.items_referenced || 0) + " из " + stats.items_total +
        " (" + (stats.items_covered_pct || 0) + "%), вручную осталось " + (stats.manual_items_remaining || 0)
      );
    });
    if (levelParts.length > 0) {
      summaryNode.textContent += " По уровням: " + levelParts.join("; ") + ".";
    }

    var autoLine = el("div", "coverage-line");
    autoLine.appendChild(el("strong", null, "Разделы с авторезультатами:"));
    var autoChips = el("span", "chip-list");
    (coverage.sections_with_automated_results || []).forEach(function (n) {
      autoChips.appendChild(el("span", "badge ok", String(n)));
    });
    autoLine.appendChild(autoChips);
    details.appendChild(autoLine);

    var manualOnly = coverage.sections_manual_only || [];
    if (manualOnly.length > 0) {
      var manualLine = el("div", "coverage-line");
      manualLine.appendChild(el("strong", null, "Только ручная проверка:"));
      var manualChips = el("span", "chip-list");
      manualOnly.forEach(function (n) {
        manualChips.appendChild(el("span", "badge", String(n)));
      });
      manualLine.appendChild(manualChips);
      details.appendChild(manualLine);
    }
    show(card, true);
  }

  function renderResult(id, result) {
    var tool = result.tool || {};
    var target = result.target || {};
    var checklist = result.checklist || {};
    var summary = result.summary || {};
    var source = result.source || {};
    var checks = Array.isArray(result.checks) ? result.checks : [];

    setText("meta-created", formatDate(result.created_at));
    setText("meta-duration", formatDuration(result.duration_ms));
    setText(
      "meta-mode",
      target.active_checks
        ? "Активные проверки (авторизация " + (target.authorized ? "подтверждена" : "не подтверждена") + ")"
        : "Только пассивные проверки (активные выключены)"
    );
    var checklistLevels = checklist.levels || {};
    setText(
      "meta-checklist",
      "v" + checklist.version + " · разделов: " + checklist.sections + " · пунктов: " + checklist.items +
      " (MVP: " + (checklistLevels.MVP || 0) + ", Growth: " + (checklistLevels.Growth || 0) + ")"
    );
    if (source.provided) {
      var srcText = "просканировано файлов: " + (source.files_scanned || 0) + " из " + (source.files_total || 0);
      if (source.walk_truncated) {
        srcText += " (достигнут лимит файлов)";
      }
      if (source.skipped_large) {
        srcText += ", пропущено крупных: " + source.skipped_large;
      }
      setText("meta-source", srcText);
    } else {
      setText("meta-source", "не передавались");
    }
    setText("meta-tool", (tool.name || "") + " " + (tool.version || ""));

    var md = byId("download-md");
    var json = byId("download-json");
    if (md) {
      md.href = "/api/audits/" + encodeURIComponent(id) + "/report.md";
    }
    if (json) {
      json.href = "/api/audits/" + encodeURIComponent(id) + "/report.json";
    }
    show(byId("meta-card"), true);
    show(byId("report-links"), true);

    setText("sum-total", summary.total || 0);
    setText("sum-pass", summary.pass || 0);
    setText("sum-fail", summary.fail || 0);
    setText("sum-warn", summary.warn || 0);
    setText("sum-manual", summary.manual || 0);
    setText("sum-error", summary.error || 0);
    show(byId("summary-grid"), true);

    renderCoverage(result);
    renderFindings(checks);
    renderErrors(checks);
    renderManual(checks);
    renderPassed(checks);

    setText("disclaimer-text", result.disclaimer || "");
    show(byId("disclaimer-card"), !!result.disclaimer);
  }

  function renderAudit(meta) {
    var id = String(meta.id || "");
    setText("audit-title", meta.target_url || id);
    setText("audit-target", "ID: " + id + " · источник: локальный сервис");
    setText("audit-status-line", (STATUS_LABELS[meta.status] || meta.status) +
      (meta.status === "running" || meta.status === "queued"
        ? " — " + (meta.progress_label || "") + " (" + (meta.progress || 0) + "%)"
        : ""));
    var progress = byId("audit-progress");
    if (progress) {
      progress.value = Number(meta.progress) || 0;
      progress.textContent = (Number(meta.progress) || 0) + "%";
    }
    setText("audit-progress-label", meta.progress_label || STATUS_LABELS[meta.status] || "");

    var errorBox = byId("audit-error");
    if (meta.status === "error") {
      show(errorBox, true);
      setText("audit-error", meta.error || "Проверка завершилась ошибкой.");
    } else {
      show(errorBox, false);
    }

    var result = meta.result;
    if (meta.status !== "done" || !result || typeof result !== "object") {
      ["meta-card", "summary-grid", "coverage-card", "findings-card", "errors-card", "manual-card", "passed-card", "disclaimer-card"].forEach(function (nodeId) {
        show(byId(nodeId), false);
      });
      return;
    }
    renderResult(id, result);
  }

  function initAudit() {
    var id = document.body.getAttribute("data-audit-id") || "";
    if (!/^[0-9a-z-]{8,40}$/.test(id)) {
      setText("audit-status-line", "Некорректный идентификатор аудита.");
      setText("audit-title", "Аудит не найден");
      return;
    }
    var timer = null;

    async function load() {
      if (timer !== null) {
        window.clearTimeout(timer);
        timer = null;
      }
      try {
        var meta = await api("/api/audits/" + encodeURIComponent(id));
        renderAudit(meta);
        if (meta.status === "queued" || meta.status === "running") {
          timer = window.setTimeout(load, 1500);
        }
      } catch (err) {
        setText("audit-status-line", "Не удалось загрузить аудит: " + err.message);
        var errorBox = byId("audit-error");
        show(errorBox, true);
        setText("audit-error", err.message || "Ошибка загрузки");
      }
    }

    load();
  }

  document.addEventListener("DOMContentLoaded", function () {
    var page = document.body.getAttribute("data-page");
    if (page === "index") {
      initIndex();
    } else if (page === "audit") {
      initAudit();
    }
  });
})();
