(() => {
    const csrfMeta = document.querySelector('meta[name="csrf-token"]');
    if (!csrfMeta) return;

    const csrfToken = csrfMeta.content;
    const warningSeconds = 5;
    let expiresAt = 0;
    let checking = false;
    let pendingAction = null;
    let redirecting = false;
    let expiryCheckSent = false;

    const warning = document.createElement("div");
    warning.id = "sessionTimeoutWarning";
    warning.setAttribute("role", "alert");
    warning.style.cssText = `
        position: fixed; top: 20px; left: 50%;
        transform: translateX(-50%);
        width: min(520px, 90%); box-sizing: border-box;
        padding: 20px; background: #10362a; color: #fff;
        border: 2px solid #e4c56c; border-radius: 14px;
        box-shadow: 0 10px 35px rgba(0,0,0,.4);
        z-index: 99999; text-align: center; display: none;
    `;
    warning.innerHTML = `
        <strong style="color:#e4c56c">Session Expiration Warning</strong>
        <p id="sessionWarningText"></p>
        <div style="display:flex;gap:10px;justify-content:center;flex-wrap:wrap">
            <button type="button" id="sessionLogout"
                style="padding:10px 18px;border:1px solid #e4c56c;
                border-radius:8px;background:transparent;color:#fff;
                cursor:pointer">Logout</button>
            <button type="button" id="sessionStay"
                style="padding:10px 18px;border:0;border-radius:8px;
                background:#e4c56c;color:#10362a;font-weight:bold;
                cursor:pointer">Stay Logged In</button>
        </div>
        <p id="sessionActionError" style="color:#ffaaaa;font-size:13px;
            margin:0" aria-live="polite"></p>
    `;
    document.body.appendChild(warning);

    const warningText = warning.querySelector("#sessionWarningText");
    const stayButton = warning.querySelector("#sessionStay");
    const logoutButton = warning.querySelector("#sessionLogout");
    const actionError = warning.querySelector("#sessionActionError");

    function redirectToLogin(timedOut = true) {
        if (redirecting) return;
        redirecting = true;
        window.location.replace("/FindIt/login_form.php" +
            (timedOut ? "?timeout=1" : ""));
    }

    // Serialize check/renew/logout requests to avoid stale responses.
    async function sessionRequest(action = "check") {
        if (redirecting) return;
        if (checking) {
            if (action !== "check") pendingAction = action;
            return;
        }
        checking = true;
        try {
            const formData = new FormData();
            formData.append("csrf_token", csrfToken);
            formData.append("action", action);

            const response = await fetch("/FindIt/session_activity.php", {
                method: "POST", body: formData,
                credentials: "same-origin", cache: "no-store"
            });
            const data = await response.json();

            if (response.status === 401 || data.expired === true) {
                redirectToLogin(action !== "logout" && pendingAction !== "logout");
                return;
            }
            if (!response.ok || !data.success) {
                throw new Error("Session request rejected.");
            }
            if (action === "logout") {
                redirectToLogin(false);
                return;
            }
            const remainingMs = Number(data.remaining_ms ??
                Number(data.remaining_seconds) * 1000);
            if (!Number.isFinite(remainingMs) || remainingMs < 0) {
                throw new Error("Invalid session deadline.");
            }
            expiresAt = performance.now() + remainingMs;
            if (action === "renew") actionError.textContent = "";
        } catch (error) {
            console.error("Session request failed:", error);
            if (action !== "check") {
                actionError.textContent = "Request failed. Please try again.";
            }
        } finally {
            checking = false;
            if (pendingAction && !redirecting) {
                const next = pendingAction;
                pendingAction = null;
                sessionRequest(next);
            } else {
                stayButton.disabled = false;
                logoutButton.disabled = false;
                updateCountdown();
            }
        }
    }

    function updateCountdown() {
        if (!expiresAt || redirecting) return;
        const remaining = Math.max(0,
            Math.ceil((expiresAt - performance.now()) / 1000));

        if (remaining <= 0) {
            warning.style.display = "block";
            warningText.textContent = "Your session has expired. Logging out...";
            stayButton.disabled = true;
            // Check immediately at zero; polling retries if necessary.
            if (!checking && !expiryCheckSent) {
                expiryCheckSent = true;
                sessionRequest();
            }
        } else if (remaining <= warningSeconds) {
            expiryCheckSent = false;
            warning.style.display = "block";
            warningText.textContent = "You will be automatically logged out in " +
                remaining + " second(s).";
        } else {
            expiryCheckSent = false;
            warning.style.display = "none";
        }
    }

    function requestAction(action) {
        if (redirecting || stayButton.disabled && action === "renew") return;
        stayButton.disabled = true;
        logoutButton.disabled = true;
        actionError.textContent = "";
        sessionRequest(action);
    }

    stayButton.addEventListener("click", () => requestAction("renew"));
    logoutButton.addEventListener("click", () => requestAction("logout"));

    setInterval(updateCountdown, 100);
    setInterval(() => sessionRequest(), 1000);
    sessionRequest();

    document.addEventListener("visibilitychange", () => {
        if (!document.hidden) sessionRequest();
    });
    window.addEventListener("pageshow", () => sessionRequest());
})();
