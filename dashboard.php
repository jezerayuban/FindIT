<?php
require_once __DIR__ . '/includes/session_guard.php';
requireAuthenticatedSession();
?>


?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>FindIt - Dashboard</title>

    <link rel="stylesheet" href="style.css">

<meta name="csrf-token" content="<?= escapeHtml(generateCsrfToken()) ?>">
</head>

<body>

<div class="dashboard-page">

    <header class="dashboard-header">

        <div class="dashboard-brand">

            <div class="dashboard-logo">
                FI
            </div>

            <div>

                <h1>FindIt</h1>

                <p>Campus Lost &amp; Found</p>

            </div>

        </div>


        <div class="dashboard-user">

            <div class="user-info">

                <span>Welcome,</span>

                <strong>
                    <?php echo htmlspecialchars($_SESSION["full_name"]); ?>
                </strong>

            </div>

            <button onclick="logout()" class="logout-button">
                Log Out
            </button>

        </div>

    </header>


    <main class="dashboard-main">
<?php if (($_SESSION['role'] ?? '') === 'admin'): ?>
    <div style="margin:20px 0;">
        <a href="admin_security.php"
           style="display:inline-block;padding:13px 22px;background:#e4c56c;color:#10362a;border-radius:10px;text-decoration:none;font-weight:bold;">
            Security Monitoring Dashboard
        </a>
    </div>
<?php endif; ?>


        <section class="dashboard-intro">

            <div class="small-label">
                CAMPUS COMMUNITY
            </div>

            <h2>
                Welcome to <span>FindIt.</span>
            </h2>

            <p>
                Report lost items, report found belongings,
                and help reconnect students with their things.
            </p>

        </section>


        <div class="dashboard-grid">


            <!-- REPORT LOST ITEM -->

            <div class="dashboard-card">

                <div class="dashboard-card-top">

                    <div class="dashboard-card-icon">
                        L
                    </div>

                    <span class="card-label">
                        REPORT
                    </span>

                </div>


                <h3>Report Lost Item</h3>

                <p>
                    Report an item that you lost around campus.
                </p>


                <a href="report.php" class="dashboard-action">

                    <span>
                        Report Item
                    </span>

                    <span>
                        →
                    </span>

                </a>

            </div>


            <!-- REPORT FOUND ITEM -->

            <div class="dashboard-card">

                <div class="dashboard-card-top">

                    <div class="dashboard-card-icon">
                        F
                    </div>

                    <span class="card-label">
                        REPORT
                    </span>

                </div>


                <h3>Report Found Item</h3>

                <p>
                    Report an item that you found around campus.
                </p>


                <a href="report_found.php" class="dashboard-action">

                    <span>
                        Report Item
                    </span>

                    <span>
                        →
                    </span>

                </a>

            </div>


            <!-- LOST ITEMS -->

            <div class="dashboard-card">

                <div class="dashboard-card-top">

                    <div class="dashboard-card-icon">
                        L
                    </div>

                    <span class="card-label">
                        BROWSE
                    </span>

                </div>


                <h3>Lost Items</h3>

                <p>
                    Browse items that students have reported as lost.
                </p>


                <a href="lost_items.php" class="dashboard-action">

                    <span>
                        View Lost Items
                    </span>

                    <span>
                        →
                    </span>

                </a>

            </div>


            <!-- FOUND ITEMS -->

            <div class="dashboard-card">

                <div class="dashboard-card-top">

                    <div class="dashboard-card-icon">
                        F
                    </div>

                    <span class="card-label">
                        BROWSE
                    </span>

                </div>


                <h3>Found Items</h3>

                <p>
                    Browse items that have been reported as found.
                </p>


                <a href="found_items.php" class="dashboard-action">

                    <span>
                        View Found Items
                    </span>

                    <span>
                        →
                    </span>

                </a>

            </div>


            <!-- MY REPORTS -->

            <div class="dashboard-card">

                <div class="dashboard-card-top">

                    <div class="dashboard-card-icon">
                        R
                    </div>

                    <span class="card-label">
                        ACTIVITY
                    </span>

                </div>


                <h3>My Reports</h3>

                <p>
                    View your lost and found item reports.
                </p>


                <a href="my_reports.php" class="dashboard-action">

                    <span>
                        View My Reports
                    </span>

                    <span>
                        →
                    </span>

                </a>

            </div>


        </div>


        <div class="dashboard-note">

            <div class="dashboard-note-icon">
                FI
            </div>

            <div>

                <strong>
                    Help reunite lost belongings.
                </strong>

                <p>
                    If you find an item around campus,
                    check the Lost Items page before keeping it.
                </p>

            </div>

        </div>

    </main>


    <footer class="dashboard-footer">

        <span>
            FindIt — Campus Lost &amp; Found System
        </span>

        <span>
            Built for the campus community
        </span>

    </footer>

</div>


<script src="script.js"></script>

<script src="session_timeout.js?v=2"></script>
</body>

</html>