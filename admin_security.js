const filterForm =
    document.getElementById("filterForm");

const monitorError =
    document.getElementById("monitorError");

let refreshInProgress = false;

function createTextElement(tag, value, className = "") {

    const element = document.createElement(tag);

    element.textContent =
        value === null || value === undefined || value === ""
            ? "—"
            : String(value);

    if (className) {
        element.className = className;
    }

    return element;
}

function emptyTable(table, columns, message) {

    const row = document.createElement("tr");

    const cell = createTextElement("td", message);

    cell.colSpan = columns;

    row.appendChild(cell);

    table.appendChild(row);
}

function renderSummary(summary) {

    Object.entries(summary).forEach(([key, value]) => {

        const element = document.getElementById(key);

        if (element) {
            element.textContent = Number(value) || 0;
        }
    });
}

function renderChart(data) {

    const chart =
        document.getElementById("failureChart");

    chart.replaceChildren();

    const maximum = Math.max(
        1,
        ...data.map(item => Number(item.total) || 0)
    );

    data.forEach(item => {

        const column =
            document.createElement("div");

        column.className = "chart-column";

        const value = createTextElement(
            "span",
            item.total,
            "chart-value"
        );

        const bar =
            document.createElement("div");

        bar.className = "chart-bar";

        bar.style.height =
            Math.max(
                1,
                (Number(item.total) / maximum) * 75
            ) + "%";

        bar.title =
            item.label + ": " + item.total + " failures";

        const label = createTextElement(
            "span",
            item.label,
            "chart-hour"
        );

        column.append(value, bar, label);

        chart.appendChild(column);
    });
}

function renderTopIps(data) {

    const table =
        document.getElementById("topIpRows");

    table.replaceChildren();

    if (!data.length) {

        emptyTable(table, 3, "No failed login records.");

        return;
    }

    data.forEach(item => {

        const row = document.createElement("tr");

        row.appendChild(
            createTextElement("td", item.ip_address)
        );

        row.appendChild(
            createTextElement("td", item.failures)
        );

        const blocked = Number(item.blocked) === 1;

        row.appendChild(
            createTextElement(
                "td",
                blocked ? "Blocked" : "Not blocked",
                blocked
                    ? "status-blocked"
                    : "status-active"
            )
        );

        table.appendChild(row);
    });
}

function renderFlags(data) {

    const container =
        document.getElementById("securityFlags");

    container.replaceChildren();

    if (!data.length) {

        container.appendChild(
            createTextElement(
                "p",
                "No security flags recorded."
            )
        );

        return;
    }

    data.forEach(item => {

        const row =
            document.createElement("div");

        const severity =
            ["high", "medium", "low"].includes(item.severity)
                ? item.severity
                : "medium";

        row.className = "flag-row " + severity;

        row.appendChild(
            createTextElement(
                "strong",
                severity.toUpperCase() + " — " + item.flag_type
            )
        );

        row.appendChild(
            createTextElement("p", item.description)
        );

        row.appendChild(
            createTextElement(
                "small",
                item.created_at
            )
        );

        container.appendChild(row);
    });
}

function renderEvents(data) {

    const table =
        document.getElementById("activityRows");

    table.replaceChildren();

    if (!data.length) {

        emptyTable(table, 7, "No matching events.");

        return;
    }

    data.forEach(item => {

        const row = document.createElement("tr");

        [
            item.created_at,
            item.event_type,
            item.username,
            item.user_id,
            item.ip_address,
            item.details,
            item.user_agent
        ].forEach(value => {

            row.appendChild(
                createTextElement("td", value)
            );
        });

        table.appendChild(row);
    });
}

function renderEventFilters(data) {

    const select =
        document.getElementById("eventFilter");

    const selected = select.value;

    select.replaceChildren();

    const first =
        document.createElement("option");

    first.value = "";
    first.textContent = "All events";

    select.appendChild(first);

    data.forEach(item => {

        const option =
            document.createElement("option");

        option.value = item.event_type;
        option.textContent = item.event_type;

        select.appendChild(option);
    });

    select.value = selected;
}

async function refreshMonitoring() {

    if (refreshInProgress) return;

    refreshInProgress = true;

    try {

        const parameters =
            new URLSearchParams(
                new FormData(filterForm)
            );

        const response = await fetch(
            "admin_security_data.php?" + parameters,
            {
                credentials: "same-origin",
                cache: "no-store"
            }
        );

        if (response.status === 401) {

            window.location.replace("login_form.php");
            return;
        }

        if (response.status === 403) {

            document.querySelector(".monitor-main")
                .replaceChildren(
                    createTextElement("h2", "Access denied.")
                );

            return;
        }

        const raw = await response.text();

        const data = JSON.parse(
            raw.replace(/\uFEFF/g, "").trim()
        );

        if (!response.ok || !data.success) {

            throw new Error("Monitoring request failed.");
        }

        renderSummary(data.summary);
        renderChart(data.chart);
        renderTopIps(data.top_ips);
        renderFlags(data.flags);
        renderEvents(data.events);
        renderEventFilters(data.event_types);

        document.getElementById("lastUpdated")
            .textContent = "Last updated: " + data.updated_at;

        monitorError.hidden = true;

    } catch (error) {

        monitorError.hidden = false;

        monitorError.textContent =
            "Unable to load security monitoring data.";

    } finally {

        refreshInProgress = false;
    }
}

filterForm.addEventListener("submit", event => {

    event.preventDefault();

    refreshMonitoring();
});

document.getElementById("clearFilters")
    .addEventListener("click", () => {

        filterForm.reset();

        refreshMonitoring();
    });

refreshMonitoring();

setInterval(refreshMonitoring, 60000);
