
document.addEventListener("DOMContentLoaded", function () {

    // ==========================================
    // AUTOMATIC AGE CALCULATION
    // ==========================================

    const birthdateInput = document.getElementById("birthdate");
    const ageInput = document.getElementById("age");

    if (birthdateInput && ageInput) {

        const errorMessage = birthdateInput
            .closest(".secure-field")
            .querySelector(".field-error");

        function calculateAge() {

            birthdateInput.setCustomValidity("");
            errorMessage.textContent = "";
            ageInput.value = "";

            if (!birthdateInput.value) {
                return;
            }

            const parts = birthdateInput.value.split("-");

            const birthYear = Number(parts[0]);
            const birthMonth = Number(parts[1]);
            const birthDay = Number(parts[2]);

            const today = new Date();

            const currentYear = today.getFullYear();
            const currentMonth = today.getMonth() + 1;
            const currentDay = today.getDate();

            const birthDate = new Date(
                birthYear,
                birthMonth - 1,
                birthDay
            );

            const currentDate = new Date(
                currentYear,
                currentMonth - 1,
                currentDay
            );

            if (
                birthDate.getFullYear() !== birthYear ||
                birthDate.getMonth() !== birthMonth - 1 ||
                birthDate.getDate() !== birthDay
            ) {

                const message = "Please enter a valid birthdate.";

                errorMessage.textContent = message;
                birthdateInput.setCustomValidity(message);

                return;
            }

            if (birthDate > currentDate) {

                const message =
                    "Birthdate cannot be in the future.";

                errorMessage.textContent = message;
                birthdateInput.setCustomValidity(message);

                return;
            }

            let age = currentYear - birthYear;

            if (
                currentMonth < birthMonth ||
                (
                    currentMonth === birthMonth &&
                    currentDay < birthDay
                )
            ) {
                age--;
            }

            ageInput.value = age;

            if (age < 18) {

                const message =
                    "You must be at least 18 years old to register.";

                errorMessage.textContent = message;
                birthdateInput.setCustomValidity(message);
            }
        }

        birthdateInput.addEventListener("input", calculateAge);
        birthdateInput.addEventListener("change", calculateAge);

        calculateAge();
    }


    // ==========================================
    // LIVE USERNAME AVAILABILITY CHECKING
    // ==========================================

    const usernameInput = document.getElementById("username");

    const usernameMessage =
        document.getElementById("usernameMessage");

    const csrfToken =
        document.querySelector('input[name="csrf_token"]');

    if (usernameInput && usernameMessage && csrfToken) {

        let usernameTimer;
        let requestVersion = 0;
        let activeRequest = null;

        function showUsernameMessage(message, status) {

            usernameMessage.textContent = message;

            if (status === "success") {

                usernameMessage.style.color = "#86efac";
                usernameInput.style.borderColor = "#86efac";

                usernameInput.setCustomValidity("");

            } else if (status === "error") {

                usernameMessage.style.color = "#ff9292";
                usernameInput.style.borderColor = "#ff9292";

                usernameInput.setCustomValidity(message);

            } else if (status === "loading") {

                usernameMessage.style.color = "#e4c56c";
                usernameInput.style.borderColor = "#e4c56c";

                usernameInput.setCustomValidity(
                    "Please wait for username verification."
                );

            } else {

                usernameInput.style.borderColor = "";
                usernameInput.setCustomValidity("");
            }
        }

        function checkUsername() {

            clearTimeout(usernameTimer);

            requestVersion++;

            const currentVersion = requestVersion;

            if (activeRequest) {
                activeRequest.abort();
                activeRequest = null;
            }

            const username = usernameInput.value;

            showUsernameMessage("", "clear");

            if (username === "") {
                return;
            }

            // Username must contain 6-16 characters.
            if (username.length < 6 || username.length > 16) {

                showUsernameMessage(
                    "Username must be between 6 and 16 characters.",
                    "error"
                );

                return;
            }

            // Must start with a letter.
            // Remaining characters must be letters or numbers.
            if (!/^[A-Za-z][A-Za-z0-9]{5,15}$/.test(username)) {

                showUsernameMessage(
                    "Username must start with a letter and contain letters and numbers only.",
                    "error"
                );

                return;
            }

            showUsernameMessage(
                "Checking username...",
                "loading"
            );

            usernameTimer = setTimeout(async function () {

                const controller = new AbortController();

                activeRequest = controller;

                const formData = new FormData();

                formData.append("username", username);

                formData.append(
                    "csrf_token",
                    csrfToken.value
                );

                try {

                    const response = await fetch(
                        "check_username.php",
                        {
                            method: "POST",
                            body: formData,
                            signal: controller.signal,
                            credentials: "same-origin",
                            cache: "no-store"
                        }
                    );

                    if (!response.ok) {
                        throw new Error("Username check failed.");
                    }

                    const result = await response.json();

                    if (currentVersion !== requestVersion) {
                        return;
                    }

                    if (result.available === true) {

                        showUsernameMessage(
                            "Username is available.",
                            "success"
                        );

                    } else {

                        showUsernameMessage(
                            result.message ||
                            "Username is already taken.",
                            "error"
                        );
                    }

                } catch (error) {

                    if (
                        error.name === "AbortError" ||
                        currentVersion !== requestVersion
                    ) {
                        return;
                    }

                    showUsernameMessage(
                        "Unable to check username. Please try again.",
                        "error"
                    );

                } finally {

                    if (activeRequest === controller) {
                        activeRequest = null;
                    }
                }

            }, 500);
        }

        usernameInput.addEventListener("input", checkUsername);
        usernameInput.addEventListener("change", checkUsername);

        checkUsername();
    }

});
