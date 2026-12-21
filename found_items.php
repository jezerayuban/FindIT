<?php

session_start();

include "db.php";

if (!isset($_SESSION["user_id"])) {
    header("Location: login.html");
    exit();
}

$sql = "SELECT reports.*, users.full_name
        FROM reports
        JOIN users ON reports.user_id = users.user_id
        WHERE report_type = 'Found'
        ORDER BY created_at DESC";

$result = mysqli_query($conn, $sql);

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta
        name="viewport"
        content="width=device-width, initial-scale=1.0"
    >

    <title>FindIt - Found Items</title>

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

                <p>
                    Campus Lost &amp; Found
                </p>
            </div>

        </div>


        <div class="app-header-right">

            <div class="app-user">

                <span>
                    Welcome,
                </span>

                <strong>
                    <?php echo htmlspecialchars($_SESSION["full_name"]); ?>
                </strong>

            </div>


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


        <div class="page-heading">

            <div>

                <div class="small-label">
                    CAMPUS COMMUNITY
                </div>

                <h2>
                    Found Items
                </h2>

                <p>
                    Browse items that have been reported as found around campus.
                </p>

            </div>

        </div>


        <div class="items-grid">


            <?php if (mysqli_num_rows($result) > 0): ?>


                <?php while ($report = mysqli_fetch_assoc($result)): ?>


                    <div class="item-card">


                        <?php if (!empty($report["image_path"])): ?>

                            <img
                                src="<?php echo htmlspecialchars($report["image_path"]); ?>"
                                alt="<?php echo htmlspecialchars($report["item_name"]); ?>"
                                class="report-image"
                            >

                        <?php endif; ?>


                        <div class="item-card-top">

                            <span class="item-badge">
                                FOUND
                            </span>

                            <span class="item-status">
                                <?php echo htmlspecialchars($report["status"]); ?>
                            </span>

                        </div>


                        <h3>
                            <?php echo htmlspecialchars($report["item_name"]); ?>
                        </h3>


                        <p class="item-description">
                            <?php echo htmlspecialchars($report["description"]); ?>
                        </p>


                        <div class="item-details">


                            <div>

                                <span>
                                    LOCATION
                                </span>

                                <strong>
                                    <?php echo htmlspecialchars($report["location"]); ?>
                                </strong>

                            </div>


                            <div>

                                <span>
                                    REPORTED BY
                                </span>

                                <strong>
                                    <?php echo htmlspecialchars($report["full_name"]); ?>
                                </strong>

                            </div>


                            <div>

                                <span>
                                    DATE REPORTED
                                </span>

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
                        F
                    </div>

                    <h3>
                        No Found Items Yet
                    </h3>

                    <p>
                        There are currently no items reported as found.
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