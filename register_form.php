
<?php

require_once __DIR__ . '/includes/security.php';
require_once __DIR__ . '/includes/validation.php';

startSecureSession();

$csrfToken = generateCsrfToken();
$programs = getDegreePrograms();

?>

<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>FindIt - Registration</title>

    <link rel="stylesheet" href="style.css">

    <style>
        .secure-register {
            width: min(850px, 92%);
            margin: 40px auto;
        }

        .register-navigation {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 25px;
            flex-wrap: wrap;
            gap: 15px;
        }

        .register-navigation a {
            color: #e4c56c;
            text-decoration: none;
            margin-left: 15px;
        }

        .secure-register-card {
            background: #10362a;
            border: 1px solid #476c56;
            border-radius: 24px;
            padding: 35px;
        }

        .secure-register-card h2 {
            color: #e4c56c;
            margin-top: 0;
        }

        .register-step {
            display: none;
        }

        .register-step.active {
            display: block;
        }

        .register-progress {
            height: 8px;
            background: #264c3d;
            border-radius: 10px;
            overflow: hidden;
            margin: 15px 0 30px;
        }

        #progressBar {
            height: 100%;
            width: 20%;
            background: #d5b65d;
            transition: width 0.2s;
        }

        #stepLabel {
            color: #e4c56c;
            font-size: 13px;
        }

        .secure-fields {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 20px;
        }

        .secure-field {
            margin-bottom: 18px;
        }

        .secure-field label {
            display: block;
            margin-bottom: 8px;
            font-size: 14px;
            font-weight: 600;
        }

        .secure-field input,
        .secure-field select {
            width: 100%;
            box-sizing: border-box;
            padding: 13px;
            background: #09271e;
            border: 1px solid #476c56;
            color: white;
            border-radius: 9px;
            font-size: 14px;
        }

        .secure-field input::placeholder {
            color: #a5b5aa;
            opacity: 1;
        }

        .secure-field input:focus,
        .secure-field select:focus {
            outline: 1px solid #d5b65d;
        }

        .secure-field input:read-only {
            background: #29473b;
        }

        .required-mark,
        .optional-mark {
            color: #ff8585;
        }

        .optional-mark {
            font-size: 11px;
            font-weight: normal;
        }

        .field-error {
            display: block;
            color: #ff9292;
            font-size: 12px;
            margin-top: 6px;
        }

        .register-buttons {
            display: flex;
            justify-content: space-between;
            gap: 15px;
            margin-top: 25px;
        }

        .step-button {
            padding: 13px 25px;
            border: none;
            border-radius: 9px;
            font-weight: 700;
            cursor: pointer;
            background: #d5b65d;
            color: #09271e;
        }

        .step-button.secondary {
            background: #294e3d;
            color: white;
        }

        .step-button:disabled {
            opacity: 0.5;
            cursor: not-allowed;
        }

        .privacy-consent {
            display: flex;
            align-items: flex-start;
            gap: 10px;
            line-height: 1.7;
            font-size: 13px;
            margin: 25px 0;
        }

        .privacy-consent a {
            color: #e4c56c;
        }

        .registration-notice {
            padding: 15px;
            border: 1px solid #8a7440;
            background: #343c27;
            border-radius: 10px;
            font-size: 13px;
            line-height: 1.6;
        }

        .secure-footer {
            text-align: center;
            color: #a5b5aa;
            font-size: 12px;
            margin-top: 25px;
        }

        .honeypot {
            position: absolute;
            left: -9999px;
        }

        /* CAPTCHA styling */
        .captcha-image-wrapper {
            margin: 12px 0;
        }

        #captchaImage {
            display: block;
            width: 240px;
            max-width: 100%;
            height: 75px;
            border-radius: 8px;
            border: 1px solid #476c56;
            background: #ebf2ed;
        }

        #refreshCaptcha {
            margin-bottom: 12px;
        }

        @media (max-width: 600px) {
            .secure-fields {
                grid-template-columns: 1fr;
                gap: 0;
            }

            .secure-register-card {
                padding: 20px;
            }
        }
    </style>

</head>

<body>

<div class="background-shape shape-one"></div>
<div class="background-shape shape-two"></div>
<div class="background-shape shape-three"></div>

<div class="secure-register">

    <div class="register-navigation">

        <div class="top-brand">

            <div class="brand-logo">FI</div>

            <div>
                <h1>FindIt</h1>
                <p>Campus Lost &amp; Found</p>
            </div>

        </div>

        <nav>
            <a href="login.html">Log-in</a>
        </nav>

    </div>

    <div class="secure-register-card">

        <div class="small-label">
            CAMPUS COMMUNITY
        </div>

        <h2>Create your account</h2>

        <p>Complete your information to join FindIt.</p>

        <span id="stepLabel">Step 1 of 5</span>

        <div class="register-progress">
            <div id="progressBar"></div>
        </div>

        <form id="secureRegisterForm" method="POST" action="register_process.php" novalidate>

            <input
                type="hidden"
                name="csrf_token"
                value="<?= escapeHtml($csrfToken) ?>"
            >

            <div class="honeypot" aria-hidden="true">

                <label for="website">Website</label>

                <input
                    type="text"
                    id="website"
                    name="website"
                    tabindex="-1"
                    autocomplete="off"
                >

            </div>

            <!-- STEP 1: PERSONAL INFORMATION -->

            <section class="register-step active">

                <h3>Personal Information</h3>

                <div class="secure-field">

                    <label for="student_id">
                        ID Number
                        <span class="required-mark">*</span>
                    </label>

                    <input
                        type="text"
                        id="student_id"
                        name="student_id"
                        placeholder="xxxx-xxxx"
                        pattern="[0-9]{4}-[0-9]{4}"
                        maxlength="9"
                        required
                    >

                    <small class="field-error"></small>

                </div>

                <div class="secure-fields">

                    <div class="secure-field">

                        <label for="first_name">
                            First Name
                            <span class="required-mark">*</span>
                        </label>

                        <input
                            type="text"
                            id="first_name"
                            name="first_name"
                            placeholder="Enter your first name"
                            minlength="2"
                            maxlength="20"
                            required
                        >

                        <small class="field-error"></small>

                    </div>

                    <div class="secure-field">

                        <label for="middle_name">
                            Middle Name
                            <span class="optional-mark">optional</span>
                        </label>

                        <input
                            type="text"
                            id="middle_name"
                            name="middle_name"
                            placeholder="Enter your middle name (optional)"
                            minlength="2"
                            maxlength="20"
                        >

                        <small class="field-error"></small>

                    </div>

                    <div class="secure-field">

                        <label for="family_name">
                            Family Name
                            <span class="required-mark">*</span>
                        </label>

                        <input
                            type="text"
                            id="family_name"
                            name="family_name"
                            placeholder="Enter your family name"
                            minlength="2"
                            maxlength="20"
                            required
                        >

                        <small class="field-error"></small>

                    </div>

                    <div class="secure-field">

                        <label for="name_extension">
                            Name Extension
                            <span class="optional-mark">optional</span>
                        </label>

                        <select
                            id="name_extension"
                            name="name_extension"
                        >
                            <option value="">None</option>
                            <option value="Jr.">Jr.</option>
                            <option value="Sr.">Sr.</option>
                            <option value="Other">Other</option>
                        </select>

                        <small class="field-error"></small>

                    </div>

                </div>

                <div
                    class="secure-field"
                    id="otherExtensionField"
                    hidden
                >

                    <label for="other_extension">
                        Specify Name Extension
                    </label>

                    <input
                        type="text"
                        id="other_extension"
                        name="other_extension"
                        placeholder="Enter name extension"
                        maxlength="20"
                    >

                    <small class="field-error"></small>

                </div>

                <div class="secure-fields">

                    <div class="secure-field">

                        <label for="birthdate">
                            Birthdate (select date)
                            <span class="required-mark">*</span>
                        </label>

                        <input
                            type="date"
                            id="birthdate"
                            name="birthdate"
                            max="<?= date('Y-m-d') ?>"
                            required
                        >

                        <small class="field-error"></small>

                    </div>

                    <div class="secure-field">

                        <label for="age">Age</label>

                        <input
                            type="number"
                            id="age"
                            name="age"
                            placeholder="Automatically calculated"
                            readonly
                        >

                    </div>

                </div>

            </section>

            <!-- STEP 2: ADDRESS INFORMATION -->

            <section class="register-step">

                <h3>Address Information</h3>

                <div class="secure-fields">

                    <div class="secure-field">

                        <label for="purok_street">
                            Purok / Street
                            <span class="required-mark">*</span>
                        </label>

                        <input
                            type="text"
                            id="purok_street"
                            name="purok_street"
                            placeholder="Enter purok or street"
                            minlength="3"
                            maxlength="50"
                            required
                        >

                        <small class="field-error"></small>

                    </div>

                    <div class="secure-field">

                        <label for="barangay">
                            Barangay
                            <span class="required-mark">*</span>
                        </label>

                        <input
                            type="text"
                            id="barangay"
                            name="barangay"
                            placeholder="Enter barangay"
                            minlength="2"
                            maxlength="50"
                            required
                        >

                        <small class="field-error"></small>

                    </div>

                    <div class="secure-field">

                        <label for="municipality">
                            Municipality / City
                            <span class="required-mark">*</span>
                        </label>

                        <input
                            type="text"
                            id="municipality"
                            name="municipality"
                            placeholder="Enter municipality or city"
                            minlength="2"
                            maxlength="50"
                            required
                        >

                        <small class="field-error"></small>

                    </div>

                    <div class="secure-field">

                        <label for="province">
                            Province
                            <span class="required-mark">*</span>
                        </label>

                        <input
                            type="text"
                            id="province"
                            name="province"
                            placeholder="Enter province"
                            minlength="2"
                            maxlength="50"
                            required
                        >

                        <small class="field-error"></small>

                    </div>

                    <div class="secure-field">

                        <label for="country">
                            Country
                            <span class="required-mark">*</span>
                        </label>

                        <input
                            type="text"
                            id="country"
                            name="country"
                            placeholder="Enter country"
                            maxlength="100"
                            value="Philippines"
                            required
                        >

                        <small class="field-error"></small>

                    </div>

                    <div class="secure-field">

                        <label for="zip_code">
                            ZIP Code
                            <span class="required-mark">*</span>
                        </label>

                        <input
                            type="text"
                            id="zip_code"
                            name="zip_code"
                            placeholder="Enter 4-digit ZIP code"
                            pattern="[0-9]{4}"
                            maxlength="4"
                            required
                        >

                        <small class="field-error"></small>

                    </div>

                </div>

            </section>

            <!-- STEP 3: CAMPUS INFORMATION -->

            <section class="register-step">

                <h3>Campus Information</h3>

                <div class="secure-field">

                    <label for="degree_program">
                        Degree Program
                        <span class="required-mark">*</span>
                    </label>

                    <select
                        id="degree_program"
                        name="degree_program"
                        required
                    >

                        <option value="">
                            Select Degree Program
                        </option>

                        <?php foreach ($programs as $program): ?>

                            <option value="<?= escapeHtml($program) ?>">
                                <?= escapeHtml($program) ?>
                            </option>

                        <?php endforeach; ?>

                    </select>

                    <small class="field-error"></small>

                </div>

                <div class="secure-fields">

                    <div class="secure-field">

                        <label for="year_level">
                            Year Level
                            <span class="required-mark">*</span>
                        </label>

                        <select
                            id="year_level"
                            name="year_level"
                            required
                        >

                            <option value="">Select Year</option>
                            <option value="1">First Year</option>
                            <option value="2">Second Year</option>
                            <option value="3">Third Year</option>
                            <option value="4">Fourth Year</option>
                            <option value="5">Fifth Year</option>

                        </select>

                        <small class="field-error"></small>

                    </div>

                    <div class="secure-field">

                        <label for="section">
                            Section
                            <span class="required-mark">*</span>
                        </label>

                        <input
                            type="text"
                            id="section"
                            name="section"
                            placeholder="Example: BSIT-2A"
                            maxlength="20"
                            pattern="[A-Za-z0-9\-]+"
                            required
                        >

                        <small class="field-error"></small>

                    </div>

                </div>

                <div class="secure-field">

                    <label for="contact_number">
                        Contact Number
                        <span class="required-mark">*</span>
                    </label>

                    <input
                        type="tel"
                        id="contact_number"
                        name="contact_number"
                        placeholder="09XXXXXXXXX"
                        pattern="09[0-9]{9}"
                        maxlength="11"
                        required
                    >

                    <small class="field-error"></small>

                </div>

            </section>

            <!-- STEP 4: ACCOUNT INFORMATION -->

            <section class="register-step">

                <h3>Account Information</h3>

                <div class="secure-field">

                    <label for="email">
                        Email
                        <span class="required-mark">*</span>
                    </label>

                    <input
                        type="email"
                        id="email"
                        name="email"
                        maxlength="100"
                        placeholder="Enter your email address"
                        required
                    >

                    <small class="field-error"></small>

                </div>

                <div class="secure-field">

                    <label for="username">
                        Username
                        <span class="required-mark">*</span>
                    </label>

                    <input
                        type="text"
                        id="username"
                        name="username"
                        placeholder="Enter your username"
                        minlength="6"
                        maxlength="16"
                        pattern="[A-Za-z][A-Za-z0-9]{5,15}"
                        autocomplete="username"
                        required
                    >

                    <small
                        id="usernameMessage"
                        class="field-error"
                    ></small>

                </div>

                <div class="secure-field">

                    <label for="password">
                        Password
                        <span class="required-mark">*</span>
                    </label>

                    <input
                        type="password"
                        id="password"
                        name="password"
                        placeholder="Enter your password"
                        minlength="8"
                        maxlength="64"
                        autocomplete="new-password"
                        required
                    >

                    <small id="strengthMessage"></small>
                    <small class="field-error"></small>

                </div>

                <div class="secure-field">

                    <label for="confirm_password">
                        Re-enter Password
                        <span class="required-mark">*</span>
                    </label>

                    <input
                        type="password"
                        id="confirm_password"
                        name="confirm_password"
                        placeholder="Re-enter your password"
                        minlength="8"
                        maxlength="64"
                        autocomplete="new-password"
                        required
                    >

                    <small class="field-error"></small>

                </div>

                <label>
                    <input type="checkbox" id="showPasswords">
                    Show Password
                </label>

            </section>

            <!-- STEP 5: ACCOUNT SECURITY -->

            <section class="register-step">

                <h3>Account Security</h3>

                <p>
                    Answer the following security questions.
                    These will be used for password recovery.
                </p>

                <?php foreach (SECURITY_QUESTIONS as $id => $question): ?>

                    <div class="secure-field">

                        <label for="answer_<?= $id ?>">
                            <?= escapeHtml($question) ?>
                            <span class="required-mark">*</span>
                        </label>

                        <input
                            type="password"
                            id="answer_<?= $id ?>"
                            name="answer_<?= $id ?>"
                            placeholder="Enter your security answer"
                            minlength="2"
                            maxlength="50"
                            pattern="[A-Za-z ]+"
                            autocomplete="off"
                            required
                        >

                        <small class="field-error"></small>

                    </div>

                <?php endforeach; ?>

                <!-- REGISTRATION CAPTCHA -->

                <div class="secure-field">

                    <label for="captcha_answer">
                        Security Verification
                        <span class="required-mark">*</span>
                    </label>

                    <p>
                        Please enter the six characters shown in the image.
                    </p>

                    <div class="captcha-image-wrapper">

                        <img
                            id="captchaImage"
                            src="captcha_image.php?purpose=register"
                            alt="Registration CAPTCHA"
                            width="240"
                            height="75"
                        >

                    </div>

                    <button
                        type="button"
                        id="refreshCaptcha"
                        class="step-button secondary"
                    >
                        Refresh CAPTCHA
                    </button>

                    <input
                        type="text"
                        id="captcha_answer"
                        name="captcha_answer"
                        placeholder="Enter CAPTCHA characters"
                        minlength="6"
                        maxlength="6"
                        pattern="[A-Za-z0-9]{6}"
                        autocomplete="off"
                        required
                    >

                    <small class="field-error"></small>

                </div>

                <!-- END REGISTRATION CAPTCHA -->

                <div class="privacy-consent">

                    <input
                        type="checkbox"
                        id="privacy_consent"
                        name="privacy_consent"
                        value="1"
                        required
                    >

                    <label for="privacy_consent">

                        I have read the

                        <a
                            href="privacy_notice.php"
                            target="_blank"
                            rel="noopener noreferrer"
                        >Privacy Notice</a>

                        and agree to the collection and processing of my
                        personal data in accordance with the
                        Data Privacy Act of 2012 (RA 10173).

                        <span class="required-mark">*</span>

                    </label>

                </div>

                <small class="field-error"></small>

                <div class="registration-notice" id="registrationResult" role="status" aria-live="polite">A six-digit verification code will be sent to your email address to verify your account.</div>

            </section>

            <!-- NAVIGATION BUTTONS -->

            <div class="register-buttons">

                <button
                    type="button"
                    id="previousButton"
                    class="step-button secondary"
                    hidden
                >
                    Previous
                </button>

                <button
                    type="button"
                    id="nextButton"
                    class="step-button"
                >
                    Next
                </button>

                <button
                    type="submit"
                    id="submitButton"
                    class="step-button"
                    hidden
                >
                    Create Account
                </button>

            </div>

        </form>

        <noscript>
            JavaScript is required to navigate this
            registration preview.
        </noscript>

        <div class="divider">
            <span>ALREADY REGISTERED?</span>
        </div>

        <a href="login.html" class="register-button">
            Back to Log-in
        </a>

    </div>

    <footer class="secure-footer">
        &copy; 2026 FindIt — Campus Lost &amp; Found.
        All rights reserved.
    </footer>

</div>

<script>

const steps = document.querySelectorAll(".register-step");

const previousButton =
    document.getElementById("previousButton");

const nextButton =
    document.getElementById("nextButton");

const submitButton =
    document.getElementById("submitButton");

const progressBar =
    document.getElementById("progressBar");

const stepLabel =
    document.getElementById("stepLabel");

let currentStep = 0;

function showStep(index) {

    steps.forEach(function(step, position) {

        step.classList.toggle(
            "active",
            position === index
        );

    });

    previousButton.hidden = index === 0;

    nextButton.hidden = index === steps.length - 1;

    submitButton.hidden = index !== steps.length - 1;

    stepLabel.textContent =
        "Step " + (index + 1) + " of " + steps.length;

    progressBar.style.width =
        ((index + 1) / steps.length * 100) + "%";

}

nextButton.addEventListener("click", function() {

    const fields = steps[currentStep].querySelectorAll(
        "input, select"
    );

    for (const field of fields) {

        if (!field.checkValidity()) {

            field.reportValidity();
            return;

        }

    }

    if (currentStep < steps.length - 1) {

        currentStep++;
        showStep(currentStep);

    }

});

previousButton.addEventListener("click", function() {

    if (currentStep > 0) {

        currentStep--;
        showStep(currentStep);

    }

});

const extension = document.getElementById("name_extension");

const otherField =
    document.getElementById("otherExtensionField");

const otherInput =
    document.getElementById("other_extension");

extension.addEventListener("change", function() {

    otherField.hidden = extension.value !== "Other";

    otherInput.required = extension.value === "Other";

    if (extension.value !== "Other") {
        otherInput.value = "";
    }

});

document.getElementById("showPasswords")
    .addEventListener("change", function() {

        const type = this.checked ? "text" : "password";

        document.getElementById("password").type = type;

        document.getElementById("confirm_password").type = type;

    });

// ==========================================
// CAPTCHA REFRESH
// ==========================================

const captchaImage = document.getElementById("captchaImage");

const refreshCaptcha =
    document.getElementById("refreshCaptcha");

const captchaAnswer =
    document.getElementById("captcha_answer");

if (captchaImage && refreshCaptcha && captchaAnswer) {

    refreshCaptcha.addEventListener("click", function() {

        captchaImage.src =
            "captcha_image.php?purpose=register&t=" + Date.now();

        captchaAnswer.value = "";
        captchaAnswer.focus();

    });

}

// Registration submission remains disabled
// until server-side validation and OTP are integrated.

document.getElementById("secureRegisterForm")
    .addEventListener("submit", async function(event) {

        event.preventDefault();

        const form = this;
        const result = document.getElementById("registrationResult");

        for (let i = 0; i < steps.length; i++) {

            const fields = steps[i].querySelectorAll("input, select");

            for (const field of fields) {

                if (!field.checkValidity()) {

                    currentStep = i;
                    showStep(currentStep);
                    field.reportValidity();
                    return;

                }

            }

        }

        submitButton.disabled = true;

        result.textContent = "Processing registration and sending verification code...";
        result.style.color = "#e4c56c";

        form.querySelectorAll(".server-error").forEach(
            element => element.remove()
        );

        try {

            const response = await fetch("register_process.php", {

                method: "POST",
                body: new FormData(form),
                credentials: "same-origin",
                cache: "no-store"

            });

            const data = await response.json();

            result.textContent = data.message;

            if (data.success) {

                result.style.color = "#9be5ad";

                if (data.redirect === "verify_registration.php") {
    window.location.replace("verify_registration.php");
    return;
}

alert(data.message);

            } else {

                result.style.color = "#ff9292";

                const field = data.field
                    ? form.elements.namedItem(data.field)
                    : null;

                if (field && field.closest) {

                    const section = field.closest(".register-step");
                    const index = Array.from(steps).indexOf(section);

                    if (index >= 0) {

                        currentStep = index;
                        showStep(currentStep);

                    }

                    const error = document.createElement("small");

                    error.className = "field-error server-error";
                    error.textContent = data.message;

                    field.insertAdjacentElement("afterend", error);
                    field.focus();

                } else {

                    alert(data.message);

                }

            }

        } catch (error) {

            result.textContent =
                "Unable to process registration. Please try again.";

            result.style.color = "#ff9292";

            alert(result.textContent);

        } finally {

            captchaImage.src =
                "captcha_image.php?purpose=register&t=" + Date.now();

            captchaAnswer.value = "";

            submitButton.disabled = false;

        }

    });

showStep(currentStep);

</script>

<script src="registration.js"></script>
<script src="password_strength.js?v=restore1"></script>
<script src="security_questions.js"></script>

</body>
</html>
