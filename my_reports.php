<?php

session_start();

include "db.php";

if (!isset($_SESSION["user_id"])) {
    header("Location: login.html");
    exit();
}

$userId = $_SESSION["user_id"];

$sql = "SELECT *
        FROM reports
        WHERE user_id = ?
        ORDER BY created_at DESC";

$stmt = mysqli_prepare($conn, $sql);

mysqli_stmt_bind_param($stmt, "i", $userId);

mysqli_stmt_execute($stmt);

$result = mysqli_stmt_get_result($stmt);

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>FindIt - My Reports</title>

    <link rel="stylesheet" href="style.css">

</head>

<body>

<div class="app-page">

    <header class="app-header">

        <div class="app-brand">

            <div class="app-logo">
                FI
            </div>

            <div>
                <h1>FindIt</h1>
                <p>Campus Lost &amp; Found</p>
            </div>

        </div>


        <div class="app-header-right">

            <div class="app-user">

                <span>Welcome,</span>

                <strong>
                    <?php echo htmlspecialchars($_SESSION["full_name"]); ?>
                </strong>

            </div>

            <button onclick="logout()" class="app-logout">
                Log Out
            </button>

        </div>

    </header>


    <main class="app-main">

        <a href="dashboard.php" class="back-link">
            ← Back to Dashboard
        </a>


        <div class="page-heading">

            <div>

                <div class="small-label">
                    YOUR ACTIVITY
                </div>

                <h2>My Reports</h2>

                <p>
                    View the lost and found items you have reported.
                </p>

            </div>

        </div>


        <div class="reports-list">

            <?php if (mysqli_num_rows($result) > 0): ?>

                <?php while ($report = mysqli_fetch_assoc($result)): ?>

                    <div class="report-card">

                        <div class="report-card-top">

                            <div>

                                <span class="report-type">
                                    <?php echo htmlspecialchars($report["report_type"]); ?>
                                </span>

                                <h3>
                                    <?php echo htmlspecialchars($report["item_name"]); ?>
                                </h3>

                            </div>


                            <span class="report-status">
                                <?php echo htmlspecialchars($report["status"]); ?>
                            </span>

                        </div>


                        <p class="report-description">
                            <?php echo htmlspecialchars($report["description"]); ?>
                        </p>


                        <div class="report-details">

                            <div>

                                <span>LOCATION</span>

                                <strong>
                                    <?php echo htmlspecialchars($report["location"]); ?>
                                </strong>

                            </div>


                            <div>

                                <span>DATE REPORTED</span>

                                <strong>
                                    <?php echo htmlspecialchars($report["created_at"]); ?>
                                </strong>

                            </div>

                        </div>

                    </div>

                <?php endwhile; ?>

            <?php else: ?>

                <div class="empty-state">

                    <div class="empty-icon">
                        R
                    </div>

                    <h3>No Reports Yet</h3>

                    <p>
                        You have not reported any lost or found items.
                    </p>

                </div>

            <?php endif; ?>

        </div>

    </main>


    <footer class="app-footer">
        FindIt — Campus Lost &amp; Found System
    </footer>

</div>


<script src="script.js"></script>

</body>

</html>