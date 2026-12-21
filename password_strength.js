document.addEventListener("DOMContentLoaded", function () {

    const passwordInput =
        document.getElementById("password");

    const confirmInput =
        document.getElementById("confirm_password");

    const strengthMessage =
        document.getElementById("strengthMessage");

    if (!passwordInput || !confirmInput || !strengthMessage) {
        return;
    }

    const passwordError = passwordInput
        .closest(".secure-field")
        .querySelector(".field-error");

    const confirmError = confirmInput
        .closest(".secure-field")
        .querySelector(".field-error");

    // Create the password strength meter
    const meter = document.createElement("div");

    meter.style.height = "6px";
    meter.style.background = "#29483a";
    meter.style.borderRadius = "10px";
    meter.style.marginTop = "10px";
    meter.style.marginBottom = "8px";
    meter.style.overflow = "hidden";
    meter.style.display = "none";

    const meterBar = document.createElement("div");

    meterBar.style.height = "100%";
    meterBar.style.width = "0%";
    meterBar.style.transition = "width 0.3s";

    meter.appendChild(meterBar);

    strengthMessage.before(meter);

    // Calculate password strength
    function getPasswordStrength(password) {

        const length =
            new TextEncoder().encode(password).length;

        if (length < 8 || length > 64) {
            return "Weak";
        }

        let score = 0;

        if (/[a-z]/.test(password)) {
            score++;
        }

        if (/[A-Z]/.test(password)) {
            score++;
        }

        if (/[0-9]/.test(password)) {
            score++;
        }

        if (/[^a-zA-Z0-9\s]/.test(password)) {
            score++;
        }

        if (score === 4 && length >= 12) {
            return "Strong";
        }

        if (score >= 3) {
            return "Medium";
        }

        return "Weak";

    }

    // Display password strength
    function checkPassword() {

        const password = passwordInput.value;

        passwordInput.setCustomValidity("");
        passwordError.textContent = "";

        if (password === "") {

            meter.style.display = "none";
            strengthMessage.textContent = "";
            passwordInput.style.borderColor = "";

            checkConfirmPassword();

            return;

        }

        meter.style.display = "block";

        const strength = getPasswordStrength(password);

        strengthMessage.textContent =
            "Password Strength: " + strength;

        strengthMessage.style.fontSize = "13px";

        if (strength === "Weak") {

            meterBar.style.width = "33%";
            meterBar.style.background = "#ff7777";

            strengthMessage.style.color = "#ff7777";
            passwordInput.style.borderColor = "#ff7777";

            let message = "Password is too weak.";

            const length =
                new TextEncoder().encode(password).length;

            if (length < 8 || length > 64) {

                message =
                    "Password must be between 8 and 64 characters.";

            }

            passwordError.textContent = message;

            passwordInput.setCustomValidity(message);

        } else if (strength === "Medium") {

            meterBar.style.width = "66%";
            meterBar.style.background = "#e4c56c";

            strengthMessage.style.color = "#e4c56c";
            passwordInput.style.borderColor = "#e4c56c";

        } else {

            meterBar.style.width = "100%";
            meterBar.style.background = "#86efac";

            strengthMessage.style.color = "#86efac";
            passwordInput.style.borderColor = "#86efac";

        }

        checkConfirmPassword();

    }

    // Check password confirmation
    function checkConfirmPassword() {

        confirmInput.setCustomValidity("");
        confirmError.textContent = "";
        confirmInput.style.borderColor = "";

        if (confirmInput.value === "") {
            return;
        }

        if (passwordInput.value !== confirmInput.value) {

            const message = "Passwords do not match.";

            confirmError.textContent = message;
            confirmError.style.color = "#ff7777";

            confirmInput.style.borderColor = "#ff7777";

            confirmInput.setCustomValidity(message);

        } else {

            confirmError.textContent = "Passwords match.";
            confirmError.style.color = "#86efac";

            confirmInput.style.borderColor = "#86efac";

        }

    }

    passwordInput.addEventListener(
        "input",
        checkPassword
    );

    confirmInput.addEventListener(
        "input",
        checkConfirmPassword
    );

    checkPassword();

});