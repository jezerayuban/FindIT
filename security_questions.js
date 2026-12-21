document.addEventListener("DOMContentLoaded", function () {

    const questionIds = [1, 4, 6];

    questionIds.forEach(function (id) {

        const input = document.getElementById(
            "answer_" + id
        );

        if (!input) {
            return;
        }

        const errorMessage = input
            .closest(".secure-field")
            .querySelector(".field-error");

        function validateAnswer(showRequired = false) {

            const answer = input.value;

            let message = "";

            input.setCustomValidity("");
            input.style.borderColor = "";
            errorMessage.textContent = "";

            if (answer === "") {

                if (showRequired) {
                    message = "Security answer is required.";
                } else {
                    return;
                }

            } else if (
                answer.length < 2 ||
                answer.length > 50
            ) {

                message =
                    "Answer must be between 2 and 50 characters.";

            } else if (!/^[A-Za-z ]+$/.test(answer)) {

                message =
                    "Answer may contain letters and spaces only.";

            } else if (answer.includes("  ")) {

                message =
                    "Double space is not allowed.";

            } else if (answer !== answer.trim()) {

                message =
                    "Answer must not start or end with a space.";

            }

            if (message !== "") {

                errorMessage.textContent = message;
                errorMessage.style.color = "#ff9292";

                input.style.borderColor = "#ff9292";
                input.setCustomValidity(message);

            } else {

                errorMessage.textContent = "Valid answer.";
                errorMessage.style.color = "#86efac";

                input.style.borderColor = "#86efac";

            }

        }

        input.addEventListener("input", function () {
            validateAnswer();
        });

        input.addEventListener("blur", function () {
            validateAnswer(true);
        });

    });

});