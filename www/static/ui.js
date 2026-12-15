(function () {
  "use strict";
  document.documentElement.classList.add("js");
  var connectionWarningDismissed = false;
  var failedRequestUrl = window.location.href;
  var connectionWarningKind = "";

  function closeMenu() {
    document.body.classList.remove("menu-open");
    var button = document.querySelector("[data-menu-toggle]");
    if (button) button.setAttribute("aria-expanded", "false");
  }
  function updateNavigation() {
    var current = window.location.pathname.toLowerCase();
    if (current.endsWith("/")) current += "index.html";
    var params = new URLSearchParams(window.location.search);
    var authority = params.get(current.endsWith("/authority.html") ? "id" : "ca");
    var filter = /^[0-9a-f]{32}$/.test(authority) ? "?ca=" + authority : "";
    document.querySelectorAll(".nav-link").forEach(function (link) {
      // Partial page navigation leaves the sidebar in place.
      if (link.hasAttribute("data-authority-link") && link.search !== filter) {
        link.search = filter;
        link.setAttribute("hx-get", link.pathname + filter);
        if (window.htmx) window.htmx.process(link);
      }
      var path = link.pathname.toLowerCase();
      var active = path === current ||
        (current.endsWith("/authority.html") && path.endsWith("/authorities.html")) ||
        (current.endsWith("/certificate.html") && path.endsWith("/certificates.html"));
      link.classList.toggle("is-active", active);
      if (active) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    });
  }
  function updatePageState() {
    updateNavigation();
    var authority = document.querySelector('#main select[name="authority"]');
    if (authority) updateValidity(authority);
    var heading = document.querySelector("#main h1");
    if (heading) document.title = heading.textContent.trim() + " · Certificate Manager";
  }
  function removeConnectionWarning() {
    var overlay = document.getElementById("connectionWarning");
    if (overlay) overlay.remove();
    connectionWarningKind = "";
  }
  function connectionRestored(kind) {
    if (connectionWarningKind && connectionWarningKind !== kind &&
        !(kind === "http" && connectionWarningKind === "network")) return;
    connectionWarningDismissed = false;
    removeConnectionWarning();
  }
  function requestUrl(event) {
    var detail = event && event.detail;
    var pathInfo = detail && detail.pathInfo;
    var requestConfig = detail && detail.requestConfig;
    if (requestConfig && requestConfig.verb === "post") return window.location.href;
    var source = (detail && detail.elt) || (event && event.target);
    var candidate = (pathInfo && (pathInfo.finalRequestPath || pathInfo.requestPath)) ||
      (requestConfig && requestConfig.path) ||
      (source && source.getAttribute &&
        (source.getAttribute("hx-get") || source.getAttribute("href")));

    if (!candidate) return failedRequestUrl;
    try {
      var url = new URL(candidate, window.location.href);
      return url.origin === window.location.origin ? url.href : failedRequestUrl;
    } catch (error) {
      return failedRequestUrl;
    }
  }
  function requestLabel(url) {
    try {
      var parsed = new URL(url, window.location.href);
      return parsed.pathname + parsed.search;
    } catch (error) {
      return "";
    }
  }
  function retryFailedRequest() {
    window.location.assign(failedRequestUrl || window.location.href);
  }
  function showConnectionWarning(title, message, event, kind) {
    if (connectionWarningDismissed) return;

    failedRequestUrl = requestUrl(event);
    connectionWarningKind = kind || "http";

    var overlay = document.getElementById("connectionWarning");
    if (!overlay) {
      overlay = document.createElement("div");
      overlay.id = "connectionWarning";
      overlay.className = "connection-overlay";
      overlay.setAttribute("role", "alertdialog");
      overlay.setAttribute("aria-modal", "true");
      overlay.setAttribute("aria-labelledby", "connectionWarningTitle");
      overlay.setAttribute("aria-describedby", "connectionWarningMessage connectionWarningRequest");

      var panel = document.createElement("div");
      panel.className = "connection-panel";

      var heading = document.createElement("h2");
      heading.id = "connectionWarningTitle";
      heading.className = "connection-title";

      var detail = document.createElement("p");
      detail.id = "connectionWarningMessage";
      detail.className = "connection-message";

      var request = document.createElement("p");
      request.id = "connectionWarningRequest";
      request.className = "connection-request";

      var actions = document.createElement("div");
      actions.className = "connection-actions";

      var retry = document.createElement("button");
      retry.type = "button";
      retry.className = "connection-button connection-button-primary";
      retry.textContent = "Retry";
      retry.addEventListener("click", retryFailedRequest);

      var dismiss = document.createElement("button");
      dismiss.type = "button";
      dismiss.className = "connection-button connection-button-secondary";
      dismiss.textContent = "Dismiss";
      dismiss.addEventListener("click", function () {
        connectionWarningDismissed = true;
        removeConnectionWarning();
      });

      actions.append(retry, dismiss);
      panel.append(heading, detail, request, actions);
      overlay.appendChild(panel);
      document.body.appendChild(overlay);
    }

    overlay.querySelector(".connection-title").textContent = title;
    overlay.querySelector(".connection-message").textContent = message;
    var label = requestLabel(failedRequestUrl);
    var requestElement = overlay.querySelector(".connection-request");
    requestElement.textContent = label ? "Requested page: " + label : "";
    requestElement.hidden = !label;
    overlay.querySelector(".connection-button-primary").focus();
  }
  function requestFailure(event, fallback) {
    var xhr = event.detail && event.detail.xhr;
    var status = xhr && xhr.status;
    if (status) return "The server returned HTTP " + status + ". Retry when the service is available.";
    return fallback;
  }
  function requestSucceeded(event) {
    if (event.detail && typeof event.detail.successful === "boolean") return event.detail.successful;
    var xhr = event.detail && event.detail.xhr;
    return Boolean(xhr && xhr.status >= 200 && xhr.status < 400);
  }
  document.addEventListener("click", function (event) {
    var guarded = event.target.closest("[data-confirm]");
    if (guarded && !window.confirm(guarded.getAttribute("data-confirm"))) {
      event.preventDefault();
      return;
    }
    var toggle = event.target.closest("[data-menu-toggle]");
    if (toggle) {
      var open = document.body.classList.toggle("menu-open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
      return;
    }
    if (event.target.closest(".nav-link") && window.matchMedia("(max-width: 760px)").matches) closeMenu();
  });
  function updateValidity(select) {
    if (!select.selectedOptions.length) return;
    var days = select.form.elements.days;
    days.max = select.selectedOptions[0].dataset.days;
    if (days.value === days.defaultValue) {
      days.defaultValue = String(Math.min(397, Number(days.max)));
      days.value = days.defaultValue;
    }
  }
  // The file picker and drop target populate the same plain-text form used
  // without JavaScript. Only submit the request when the operator asks.
  var csrRead = 0;
  function resetCsrStatus(form) {
    var error = form.querySelector("[role=alert]");
    if (error) error.remove();
    var drop = form.querySelector("[data-csr-drop]");
    drop.classList.remove("has-error");
    return drop;
  }
  async function readCsr(form, files) {
    var serial = ++csrRead;
    var drop = resetCsrStatus(form);
    var text = form.elements.csr;
    var status = drop.querySelector("[role=status]");
    var file = files[0];
    text.value = "";
    if (files.length !== 1 || !file.size || file.size > text.maxLength) {
      drop.classList.add("has-error");
      status.textContent = "Choose one PEM request up to 8 KB.";
      return;
    }
    status.textContent = "Reading request…";
    var pem;
    try { pem = (await file.text()).trim(); } catch (_) { pem = ""; }
    if (serial !== csrRead || !form.isConnected) return;
    if (!/^-----BEGIN ((?:NEW )?CERTIFICATE REQUEST)-----\s+[A-Za-z0-9+/=\s]+-----END \1-----$/.test(pem)) {
      drop.classList.add("has-error");
      status.textContent = "Select a PEM certificate signing request. Never submit a private key.";
      return;
    }
    text.value = pem;
    status.textContent = file.name + " loaded for review";
  }
  document.addEventListener("input", function (event) {
    if (!event.target.matches('[data-csr-form] textarea[name="csr"]')) return;
    ++csrRead;
    // A multi-line paste can generate more input events after we clear it.
    if (!event.target.value && event.target.form.querySelector(".csr-drop.has-error")) return;
    var drop = resetCsrStatus(event.target.form);
    if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(event.target.value)) {
      event.target.value = "";
      drop.classList.add("has-error");
      drop.querySelector("[role=status]").textContent = "Private key removed. Paste only the certificate signing request.";
      return;
    }
    drop.querySelector("[role=status]").textContent = "One PEM text file (.csr or .pem), up to 8 KB";
  });
  ["dragover", "dragleave", "drop"].forEach(function (type) {
    document.addEventListener(type, function (event) {
      var drop = document.querySelector("[data-csr-drop]");
      if (!drop || !event.dataTransfer) return;
      if (type !== "dragleave" && !Array.from(event.dataTransfer.types).includes("Files")) return;
      event.preventDefault();
      drop.classList.toggle("is-over", type === "dragover");
      if (type === "drop") readCsr(drop.closest("form"), event.dataTransfer.files);
    });
  });
  document.addEventListener("submit", function (event) {
    var form = event.target;
    if (!form.matches("[data-sign-csr]")) return;
    form.querySelector("button").disabled = true;
    form.querySelector("[role=status]").textContent = "Download requested. Check your browser’s downloads.";
  });
  document.addEventListener("change", function (event) {
    if (event.target.matches("[data-csr-file]") && event.target.files.length) {
      readCsr(event.target.form, event.target.files);
      event.target.value = "";
    }
    if (event.target.matches('select[name="authority"]')) updateValidity(event.target);
  });
  document.addEventListener("htmx:beforeSwap", function (event) {
    var detail = event.detail;
    var form = detail.requestConfig && detail.requestConfig.elt;
    if (!form || form.tagName !== "FORM" || detail.xhr.status < 400) return;
    var doc = new DOMParser().parseFromString(detail.xhr.responseText, "text/html");
    var message = doc.querySelector('[role="alert"]');
    if (!message) return;
    // Keep the form, including the operator's values, available for correction.
    detail.shouldSwap = false;
    detail.isError = false;
    var alert = form.querySelector("[role=alert]");
    if (!alert) {
      alert = document.createElement("div");
      alert.className = "alert alert-error";
      alert.setAttribute("role", "alert");
      alert.tabIndex = -1;
      form.prepend(alert);
    }
    alert.textContent = message.textContent;
    alert.focus();
  });
  document.addEventListener("htmx:afterSwap", function () {
    updatePageState();
    closeMenu();
    window.scrollTo({top: 0, behavior: "instant"});
  });
  document.body.addEventListener("htmx:afterRequest", function (event) {
    if (requestSucceeded(event)) {
      connectionRestored("http");
    } else {
      showConnectionWarning(
        "Page update failed",
        requestFailure(event, "The server could not be reached. Check the connection and try again."),
        event
      );
    }
  });
  document.addEventListener("htmx:beforeRequest", function () {
    connectionWarningDismissed = false;
  }, true);
  document.addEventListener("htmx:sendError", function (event) {
    showConnectionWarning(
      "Server unavailable",
      requestFailure(event, "The server could not be reached. Check the connection and try again."),
      event
    );
  }, true);
  document.addEventListener("htmx:timeout", function (event) {
    showConnectionWarning("Request timed out", "Check the current status before submitting the form again.", event);
  }, true);
  document.addEventListener("htmx:responseError", function (event) {
    showConnectionWarning(
      "Page update failed",
      requestFailure(event, "The server rejected the page update. Try again."),
      event
    );
  }, true);
  window.addEventListener("offline", function () {
    showConnectionWarning(
      "Network unavailable",
      "This device is offline. Reconnect to the network and try again.",
      undefined,
      "network"
    );
  });
  window.addEventListener("online", function () {
    var overlay = document.getElementById("connectionWarning");
    if (overlay && connectionWarningKind === "network") {
      overlay.querySelector(".connection-title").textContent = "Network connection restored";
      overlay.querySelector(".connection-message").textContent =
        "Retry the requested page to confirm that the server is available.";
    }
  });
  function scheduleNavigationSync() {
    window.setTimeout(updatePageState, 50);
  }
  document.body.addEventListener("htmx:historyRestore", scheduleNavigationSync);
  window.addEventListener("popstate", scheduleNavigationSync);
  document.addEventListener("DOMContentLoaded", updatePageState);
}());
