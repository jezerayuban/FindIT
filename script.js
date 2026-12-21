const registerForm = document.getElementById("registerForm");
const loginForm = document.getElementById("loginForm");

// Redirect old registration form.
if (registerForm) {

    registerForm.addEventListener("submit", function (event) {

        event.preventDefault();

        window.location.href = "register_form.php";

    });
}

// Redirect any old login form.
if (loginForm) {

    loginForm.addEventListener("submit", function (event) {

        event.preventDefault();

        window.location.replace("login_form.php");

    });
}

// CSRF-protected logout.
async function logout() {

    const csrfMeta = document.querySelector(
        'meta[name="csrf-token"]'
    );

    if (!csrfMeta) {

        alert("Please refresh the page before logging out.");
        return;
    }

    const formData = new FormData();

    formData.append("csrf_token", csrfMeta.content);

    try {

        const response = await fetch(
            "/FindIt/logout.php",
            {
                method: "POST",
                body: formData,
                credentials: "same-origin",
                cache: "no-store"
            }
        );

        const data = await response.json();

        if (response.ok && data.success) {

            window.location.replace(
                "/FindIt/login_form.php"
            );

            return;
        }

        alert(
            data.message || "Unable to log out."
        );

    } catch (error) {

        console.error("Logout failed:", error);

        alert("Unable to log out. Please try again.");

    }
}

// Show and hide password.
const passwordToggle = document.getElementById("passwordToggle");
const passwordInput = document.getElementById("loginPwd");
const eyeIcon = document.getElementById("eyeIcon");

if (passwordToggle && passwordInput && eyeIcon) {

    passwordToggle.addEventListener("click", function () {

        if (passwordInput.type === "password") {

            passwordInput.type = "text";

            eyeIcon.textContent = "◎";

            passwordToggle.setAttribute(
                "aria-label",
                "Hide password"
            );

        } else {

            passwordInput.type = "password";

            eyeIcon.textContent = "◉";

            passwordToggle.setAttribute(
                "aria-label",
                "Show password"
            );

        }

    });
}