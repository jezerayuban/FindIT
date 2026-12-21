
const secureForm =
    document.getElementById("secureLoginForm");

const secureButton =
    document.getElementById("secureLoginButton");

const secureMessage =
    document.getElementById("loginMessage");

const secureRegisterLink =
    document.getElementById("registerLink");

const secureCaptcha =
    document.getElementById("loginCaptchaImage");

const secureCaptchaAnswer =
    document.getElementById("captcha_answer");

const usernameInput =
    document.getElementById("loginUsername");

const forgotContainer =
    document.getElementById("forgotPasswordContainer");

let lockTimer = null;
let lockedUntil = 0;
let busy = false;
let statusTimer = null;
let statusVersion = 0;

function showLoginMessage(message, type = "error") {

    secureMessage.hidden = false;
    secureMessage.className = "login-message " + type;
    secureMessage.textContent = message;
}

function refreshSecureCaptcha() {

    secureCaptcha.src =
        "captcha_image.php?purpose=login&t=" + Date.now();

    secureCaptchaAnswer.value = "";
}

function currentLoginUsername() {

    return usernameInput.value.trim().toLowerCase();
}

function showForgot(visible) {

    if (forgotContainer) {
        forgotContainer.hidden = !visible;
    }
}

function unlockInterface() {

    clearInterval(lockTimer);

    lockedUntil = 0;

    secureButton.disabled = busy;

    secureRegisterLink.style.pointerEvents = "";
    secureRegisterLink.style.opacity = "";

    secureRegisterLink.removeAttribute("aria-disabled");
    secureRegisterLink.removeAttribute("tabindex");
}

function startLockCountdown(seconds, message) {

    clearInterval(lockTimer);

    lockedUntil = Date.now() + seconds * 1000;

    secureButton.disabled = true;

    secureRegisterLink.style.pointerEvents = "none";
    secureRegisterLink.style.opacity = "0.4";

    secureRegisterLink.setAttribute("aria-disabled", "true");

    secureRegisterLink.setAttribute("tabindex", "-1");

    function update() {

        const remaining = Math.max(
            0,
            Math.ceil((lockedUntil - Date.now()) / 1000)
        );

        if (remaining <= 0) {

            unlockInterface();

            showLoginMessage(
                "You may try again.",
                "success"
            );

            refreshSecureCaptcha();

            return;
        }

        showLoginMessage(
            message + " Try again in "
            + remaining + " seconds."
        );
    }

    update();

    lockTimer = setInterval(update, 1000);
}

async function checkLoginStatus() {

    if (busy) return;

    const version = ++statusVersion;

    const username = currentLoginUsername();

    showForgot(false);

    const formData = new FormData();

    formData.append("username", username);

    formData.append(
        "csrf_token",
        secureForm.querySelector(
            '[name="csrf_token"]'
        ).value
    );

    try {

        const response = await fetch(
            "login_status.php",
            {
                method: "POST",
                body: formData,
                credentials: "same-origin",
                cache: "no-store"
            }
        );

        const raw = await response.text();

        const data = JSON.parse(
            raw.replace(/\uFEFF/g, "").trim()
        );

        if (
            version !== statusVersion ||
            busy ||
            username !== currentLoginUsername()
        ) return;

        if (!response.ok || !data.success) return;

        showForgot(data.forgot_password === true);

        if (data.remaining_seconds > 0) {

            startLockCountdown(
                data.remaining_seconds,
                data.ip_blocked
                    ? "Your IP address is temporarily blocked."
                    : "Account temporarily locked."
            );

        } else {

            unlockInterface();

            secureMessage.hidden = true;
        }

    } catch (error) {

        console.error("Login status check failed.");
    }
}

usernameInput.addEventListener("input", () => {

    statusVersion++;

    clearTimeout(statusTimer);

    showForgot(false);

    try {

        localStorage.setItem(
            "findit_last_username",
            usernameInput.value
        );

    } catch (error) {}

    statusTimer = setTimeout(
        checkLoginStatus,
        350
    );
});

secureRegisterLink.addEventListener("click", event => {

    if (Date.now() < lockedUntil) {
        event.preventDefault();
    }
});

try {

    if (!usernameInput.value) {

        usernameInput.value =
            localStorage.getItem(
                "findit_last_username"
            ) || "";
    }

} catch (error) {}

secureForm.addEventListener("submit", async event => {

    event.preventDefault();

    if (busy || Date.now() < lockedUntil) {
        return;
    }

    statusVersion++;

    busy = true;

    secureButton.disabled = true;

    let redirecting = false;

    const submittedUsername = currentLoginUsername();

    try {

        const response = await fetch(
            "login.php",
            {
                method: "POST",
                body: new FormData(secureForm),
                credentials: "same-origin",
                cache: "no-store"
            }
        );

        const raw = await response.text();

        const data = JSON.parse(
            raw.replace(/\uFEFF/g, "").trim()
        );

        if (
            response.ok &&
            data.success &&
            data.redirect === "verify_login.php"
        ) {

            redirecting = true;

            window.location.replace(
                "verify_login.php"
            );

            return;
        }

        // A response for an earlier username must
        // not affect a new username.
        if (submittedUsername !== currentLoginUsername()) {
            return;
        }

        let message =
            data.message || "Login failed.";

        if (typeof data.attempts === "number") {

            // The backend locks the account every
            // three failed passwords.
            // The stored total is cumulative across
            // progressive lockout tiers.
            const cycleSize = 3;

            const isLocked = response.status === 429 &&
                Number(data.remaining_seconds) > 0;

            const remainingAttempts = isLocked
                ? 0
                : cycleSize - (Math.max(0, data.attempts) % cycleSize);

            message += " Remaining attempts: " + remainingAttempts + ".";

            showForgot(
                data.forgot_password === true
            );
        }

        showLoginMessage(message);

        if (
            response.status === 429 &&
            Number(data.remaining_seconds) > 0
        ) {

            startLockCountdown(
                Number(data.remaining_seconds),
                message
            );
        }

    } catch (error) {

        if (submittedUsername === currentLoginUsername()) {
            showLoginMessage(
                "Unable to log in. Please try again."
            );
        }

    } finally {

        busy = false;

        if (!redirecting) {

            refreshSecureCaptcha();

            secureButton.disabled =
                Date.now() < lockedUntil;

            // A status lookup scheduled during login
            // may have been skipped.
            // Fetch the current account's state
            // once the request finishes.
            if (submittedUsername !== currentLoginUsername()) {

                showForgot(false);

                clearTimeout(statusTimer);

                checkLoginStatus();
            }
        }
    }
});

checkLoginStatus();

window.addEventListener(
    "pageshow",
    event => {

        if (event.persisted) {
            checkLoginStatus();
        }
    }
);