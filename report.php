<?php

require_once __DIR__ . '/includes/session_guard.php';
requireAuthenticatedSession();

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta
        name="viewport"
        content="width=device-width, initial-scale=1.0"
    >

    <title>FindIt - Report Lost Item</title>

    <link rel="stylesheet" href="style.css">

<meta name="csrf-token" content="<?= escapeHtml(generateCsrfToken()) ?>">
</head>


<body>


<div class="background-shape shape-one"></div>
<div class="background-shape shape-two"></div>
<div class="background-shape shape-three"></div>


<div class="app-page">


    <header class="app-header">

        <a href="dashboard.php" class="app-brand">

            <div class="app-logo">
                FI
            </div>

            <div>
                <h1>FindIt</h1>
                <p>Campus Lost &amp; Found</p>
            </div>

        </a>


        <div class="app-header-right">

            <span class="app-user">
                <?php echo htmlspecialchars($_SESSION["full_name"]); ?>
            </span>

            <button
                onclick="logout()"
                class="app-logout"
            >
                Log Out
            </button>

        </div>

    </header>


    <main class="app-main">


        <a href="dashboard.php" class="back-link">
            ← Back to Dashboard
        </a>


        <div class="form-layout">


            <section class="form-info">

                <div class="small-label">
                    LOST ITEM
                </div>

                <h2>
                    Lost something?
                    <span>Report it.</span>
                </h2>

                <p>
                    Tell the campus community about the item
                    you lost. Providing accurate details can
                    make it easier to find.
                </p>


                <div class="info-note">

                    <span>●</span>

                    <div>

                        <strong>
                            Make your report detailed
                        </strong>

                        <p>
                            Include the item name, description,
                            where you last saw it, and a photo
                            if available.
                        </p>

                    </div>

                </div>

            </section>


            <section class="form-card">

                <div class="card-top">

                    <div class="mini-logo">
                        FI
                    </div>

                    <div class="secure-text">
                        LOST ITEM REPORT
                    </div>

                </div>


                <h3>
                    Report Lost Item
                </h3>

                <p class="form-subtitle">
                    Enter the details of the item you lost.
                </p>


                <form
                    action="submit_report.php"
                    method="POST"
                    enctype="multipart/form-data"
                >
<input type="hidden" name="csrf_token"
       value="<?= escapeHtml(generateCsrfToken()) ?>">


                    <input
                        type="hidden"
                        name="report_type"
                        value="Lost"
                    >


                    <div class="app-input-group">

                        <label for="item_name">
                            Item Name
                        </label>

                        <div class="app-input-wrapper">

                            <span class="app-input-symbol">
                                I
                            </span>

                            <input
                                type="text"
                                id="item_name"
                                name="item_name"
                                placeholder="Example: Black Wallet"
                                required
                            >

                        </div>

                    </div>


                    <div class="app-input-group">

                        <label for="description">
                            Description
                        </label>

                        <div class="app-input-wrapper textarea-wrapper">

                            <span class="app-input-symbol">
                                D
                            </span>

                            <textarea
                                id="description"
                                name="description"
                                placeholder="Describe the item, color, brand, or other details..."
                                required
                            ></textarea>

                        </div>

                    </div>


                    <div class="app-input-group">

                        <label for="location">
                            Last Seen Location
                        </label>

                        <div class="app-input-wrapper">

                            <span class="app-input-symbol">
                                L
                            </span>

                            <input
                                type="text"
                                id="location"
                                name="location"
                                placeholder="Example: Library"
                                required
                            >

                        </div>

                    </div>


                    <!-- ITEM IMAGE -->

                    <div class="app-input-group">

                        <label for="item_image">
                            Item Image
                        </label>

                        <div class="app-input-wrapper">

                            <input
                                type="file"
                                id="item_image"
                                name="item_image"
                                accept="image/jpeg,image/png,image/webp"
                            >

                        </div>

                    </div>


                    <button
                        type="submit"
                        class="app-submit"
                    >

                        <span>
                            Submit Lost Report
                        </span>

                        <span>
                            →
                        </span>

                    </button>


                </form>


            </section>


        </div>


    </main>


    <footer class="app-footer">

        <span>FINDIT</span>

        <span>
            Campus Lost &amp; Found System
        </span>

    </footer>


</div>


<script src="script.js"></script>


<script src="session_timeout.js?v=1"></script>
</body>

</html>