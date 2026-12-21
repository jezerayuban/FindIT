<?php

require_once __DIR__ . '/includes/security.php';

startSecureSession();

header('Cache-Control: no-store');

$csrfToken = generateCsrfToken();

?>
<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>FindIt - Secure Login</title>

    <link rel="stylesheet" href="style.css">

    <style>

        .login-captcha {
            margin: 20px 0;
        }

        .login-captcha img {
            display: block;
            width: 240px;
            max-width: 100%;
            height: 75px;
            border: 1px solid #476c56;
            border-radius: 8px;
            margin: 10px 0;
        }

        .captcha-refresh {
            color: #e4c56c;
            background: transparent;
            border: 1px solid #476c56;
            padding: 8px 12px;
            border-radius: 7px;
            cursor: pointer;
            margin-bottom: 12px;
        }

        .captcha-refresh:hover {
            background: #294e3d;
        }

        .required-mark {
            color: #ff8585;
        }

        .login-message {
            padding: 12px;
            border-radius: 8px;
            margin: 15px 0;
            font-size: 13px;
            line-height: 1.5;
        }

        .login-message.error {
            color: #ffaaaa;
            background: rgba(220, 70, 70, .12);
            border: 1px solid #b85b5b;
        }

        .login-message.success {
            color: #a6efb5;
            background: rgba(70, 180, 100, .12);
            border: 1px solid #69ad79;
        }

        .login-message[hidden] {
            display: none;
        }

        .login-footer {
            margin-top: 25px;
            text-align: center;
            font-size: 12px;
            color: #a5b5aa;
        }

        .secure-honeypot {
            position: absolute;
            left: -9999px;
        }

        .login-button:disabled {
            opacity: .5;
            cursor: not-allowed;
        }

    </style>

</head>

<body>

<div class="background-shape shape-one"></div>
<div class="background-shape shape-two"></div>
<div class="background-shape shape-three"></div>

<div class="login-page">

    <div class="top-brand">

        <div class="brand-logo">
            FI
        </div>

        <div>
            <h1>FindIt</h1>
            <p>Campus Lost &amp; Found</p>
        </div>

    </div>

    <div class="glass-container">

        <div class="glass-info">

            <div class="small-label">
                CAMPUS COMMUNITY
            </div>

            <h2>
                Lost something?
                <span>Find it.</span>
            </h2>

            <p>
                FindIt helps students report lost items,
                discover found belongings, and reconnect
                them with their rightful owners.
            </p>

            <div class="feature-box">

                <div class="feature-icon">
                    L
                </div>

                <div>
                    <strong>Lost Items</strong>
                    <small>Report something you can't find.</small>
                </div>

            </div>

            <div class="feature-box">

                <div class="feature-icon">
                    F
                </div>

                <div>
                    <strong>Found Items</strong>
                    <small>Help return an item to its owner.</small>
                </div>

            </div>

            <div class="glass-note">

                <span>●</span>

                <div>
                    <strong>Built for students</strong>

                    <p>
                        A simple way to reconnect
                        people with their belongings.
                    </p>
                </div>

            </div>

        </div>

        <div class="login-card">

            <div class="card-top">

                <div class="mini-logo">
                    FI
                </div>

                <div class="secure-text">
                    SECURE STUDENT PORTAL
                </div>

            </div>

            <h3>Welcome back</h3>

            <p class="login-subtitle">
                Sign in securely to continue to FindIt.
            </p>

            <form
                id="secureLoginForm"
                method="POST"
                action="login.php"
            >

                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?= escapeHtml($csrfToken) ?>"
                >

                <div class="secure-honeypot" aria-hidden="true">

                    <label for="website">Website</label>

                    <input
                        type="text"
                        id="website"
                        name="website"
                        tabindex="-1"
                        autocomplete="off"
                    >

                </div>

                <div class="input-group">

                    <label for="loginUsername">
                        Username
                        <span class="required-mark">*</span>
                    </label>

                    <div class="input-wrapper">

                        <span class="input-symbol">
                            @
                        </span>

                        <input
                            type="text"
                            id="loginUsername"
                            name="loginUsername"
                            placeholder="Enter your username"
                            minlength="6"
                            maxlength="16"
                            pattern="[A-Za-z][A-Za-z0-9]{5,15}"
                            autocomplete="username"
                            required
                        >

                    </div>

                </div>

                <div class="input-group">

                    <label for="loginPwd">
                        Password
                        <span class="required-mark">*</span>
                    </label>

                    <div class="input-wrapper">

                        <span class="input-symbol">
                            •
                        </span>

                        <input
                            type="password"
                            id="loginPwd"
                            name="loginPwd"
                            placeholder="Enter your password"
                            minlength="8"
                            maxlength="64"
                            autocomplete="current-password"
                            required
                        >

                        <button
                            type="button"
                            class="password-toggle"
                            id="passwordToggle"
                            aria-label="Show password"
                        >

                            <span id="eyeIcon">
                                ◉
                            </span>

                        </button>

                    </div>

                </div>

                <div class="login-captcha">

                    <label for="captcha_answer">

                        CAPTCHA Verification

                        <span class="required-mark">*</span>

                    </label>

                    <img
                        src="captcha_image.php?purpose=login"
                        id="loginCaptchaImage"
                        alt="CAPTCHA verification code"
                        width="240"
                        height="75"
                    >

                    <button
                        type="button"
                        class="captcha-refresh"
                        id="refreshLoginCaptcha"
                    >
                        Refresh CAPTCHA
                    </button>

                    <div class="input-wrapper">

                        <input
                            type="text"
                            id="captcha_answer"
                            name="captcha_answer"
                            placeholder="Enter the six characters"
                            minlength="6"
                            maxlength="6"
                            pattern="[A-Za-z0-9]{6}"
                            autocomplete="off"
                            required
                        >

                    </div>

                </div>

                <div
                    class="login-message"
                    id="loginMessage"
                    role="status"
                    aria-live="polite"
                    hidden
                ></div>

                <button
                    type="submit"
                    class="login-button"
                    id="secureLoginButton"
                >

                    <span>Log In</span>

                    <span class="arrow">→</span>

                </button>

            </form>
<div id="forgotPasswordContainer"
     style="margin:15px 0;text-align:center;"
     hidden>

    <a href="forgot_password.php"
       style="color:#e4c56c;font-size:14px;">
        Forgot Password? Reset Here
    </a>

</div>

            <div class="divider">

                <span>NEW TO FINDIT?</span>

            </div>

            <a
                href="register_form.php"
                class="register-button"
                id="registerLink"
            >

                Create an account

            </a>

            <p class="bottom-text">
                Campus Lost &amp; Found System
            </p>

        </div>

    </div>

    <div class="bottom-stats">

        <div class="stat">
            <strong>LOST</strong>
            <span>Report an item</span>
        </div>

        <div class="stat-line"></div>

        <div class="stat">
            <strong>FOUND</strong>
            <span>Help someone</span>
        </div>

        <div class="stat-line"></div>

        <div class="stat">
            <strong>RETURN</strong>
            <span>Reconnect items</span>
        </div>

    </div>

    <footer class="login-footer">

        &copy; 2026 FindIt — Campus Lost &amp; Found.
        All rights reserved.

    </footer>

</div>

<script src="script.js?v=3"></script>

<script>

const loginCaptchaImage =
    document.getElementById("loginCaptchaImage");

const loginCaptchaInput =
    document.getElementById("captcha_answer");

document.getElementById("refreshLoginCaptcha")
    .addEventListener("click", function () {

        loginCaptchaImage.src =
            "captcha_image.php?purpose=login&t="
            + Date.now();

        loginCaptchaInput.value = "";
        loginCaptchaInput.focus();

    });

</script>
<script src="secure_login.js?v=4"></script>

</body>
</html>