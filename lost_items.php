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
        WHERE report_type = 'Lost'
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

    <title>FindIt - Lost Items</title>

    <link rel="stylesheet" href="style.css">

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

            <button
                onclick="logout()"
                class="logout-button"
            >
                Log Out
            </button>

        </div>

    </header>


    <main class="dashboard-main">


        <a href="dashboard.php" class="back-link">
            ← Back to Dashboard
        </a>


        <section class="page-heading">

            <div class="small-label">
                CAMPUS COMMUNITY
            </div>

            <h2>
                Lost Items
            </h2>

            <p>
                Browse items that students have reported as lost around campus.
            </p>

        </section>


        <div class="dashboard-grid">


            <?php if (mysqli_num_rows($result) > 0): ?>


                <?php while ($report = mysqli_fetch_assoc($result)): ?>


                    <div class="dashboard-card">


                        <?php if (!empty($report["image_path"])): ?>

                            <img
                                src="<?php echo htmlspecialchars($report["image_path"]); ?>"
                                alt="<?php echo htmlspecialchars($report["item_name"]); ?>"
                                class="report-image"
                            >

                        <?php endif; ?>


                        <div class="dashboard-card-top">

                            <div class="dashboard-card-icon">
                                L
                            </div>

                            <span class="card-label">
                                LOST
                            </span>

                        </div>


                        <h3>
                            <?php echo htmlspecialchars($report["item_name"]); ?>
                        </h3>


                        <p>
                            <?php echo htmlspecialchars($report["description"]); ?>
                        </p>


                        <div class="item-details">


                            <div>

                                <span>LAST SEEN</span>

                                <strong>
                                    <?php echo htmlspecialchars($report["location"]); ?>
                                </strong>

                            </div>


                            <div>

                                <span>REPORTED BY</span>

                                <strong>
                                    <?php echo htmlspecialchars($report["full_name"]); ?>
                                </strong>

                            </div>


                            <div>

                                <span>DATE REPORTED</span>

                                <strong>
                                    <?php echo htmlspecialchars($report["created_at"]); ?>
                                </strong>

                            </div>


                        </div>


                        <button
                            type="button"
                            class="dashboard-action"
                            onclick="alert('I Found This feature will be added next.')"
                        >

                            <span>
                                I FOUND THIS
                            </span>

                            <span>
                                →
                            </span>

                        </button>


                    </div>


                <?php endwhile; ?>


            <?php else: ?>


                <div class="dashboard-card">

                    <div class="dashboard-card-top">

                        <div class="dashboard-card-icon">
                            L
                        </div>

                        <span class="card-label">
                            LOST
                        </span>

                    </div>


                    <h3>
                        No Lost Items Yet
                    </h3>


                    <p>
                        There are currently no items reported as lost.
                    </p>

                </div>


            <?php endif; ?>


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


</body>

</html>