/* =========================================================
   THREADGUARD AI
   PDF REPORT EXPORT
   ========================================================= */

(function () {

    "use strict";


    function escapeHtml(value) {

        return String(value ?? "")
            .replaceAll("&", "&amp;")
            .replaceAll("<", "&lt;")
            .replaceAll(">", "&gt;")
            .replaceAll('"', "&quot;")
            .replaceAll("'", "&#039;");

    }


    function getReportRecords() {

        if (
            typeof reportData !== "undefined" &&
            Array.isArray(reportData)
        ) {
            return reportData;
        }

        return [];

    }


    function getSelectedDateRange() {

        const from =
            document.getElementById(
                "reportFrom"
            )?.value || "";

        const to =
            document.getElementById(
                "reportTo"
            )?.value || "";

        return {
            from,
            to
        };

    }


    function getRiskCounts(records) {

        return {

            total: records.length,

            high:
                records.filter(
                    record =>
                        record.risk_level === "HIGH"
                ).length,

            medium:
                records.filter(
                    record =>
                        record.risk_level === "MEDIUM"
                ).length,

            low:
                records.filter(
                    record =>
                        record.risk_level === "LOW"
                ).length

        };

    }


    function generateReportHTML(
        records,
        from,
        to
    ) {

        const counts =
            getRiskCounts(records);


        const dateRange =
            from || to
                ? `${from || "Beginning"} to ${to || "Today"}`
                : "All available analyses";


        const generatedAt =
            new Date().toLocaleString();


        const rows =
            records.map(
                (record, index) => {

                    return `
                        <tr>

                            <td>
                                ${index + 1}
                            </td>

                            <td>
                                ${escapeHtml(
                                    record.id
                                )}
                            </td>

                            <td class="post-text">
                                ${escapeHtml(
                                    record.post_text
                                )}
                            </td>

                            <td>
                                ${escapeHtml(
                                    record.risk_score
                                )}
                            </td>

                            <td>
                                <span class="risk ${String(
                                    record.risk_level || ""
                                ).toLowerCase()}">
                                    ${escapeHtml(
                                        record.risk_level ||
                                        "UNKNOWN"
                                    )}
                                </span>
                            </td>

                            <td>
                                ${escapeHtml(
                                    record.ml_prediction ||
                                    "UNKNOWN"
                                )}
                            </td>

                            <td>
                                ${escapeHtml(
                                    record.ti_score ??
                                    0
                                )}
                            </td>

                            <td>
                                ${escapeHtml(
                                    record.created_at
                                )}
                            </td>

                        </tr>
                    `;

                }
            ).join("");


        return `

<!DOCTYPE html>

<html>

<head>

    <meta charset="UTF-8">

    <title>
        ThreadGuard AI Security Report
    </title>


    <style>

        @page {

            size: A4 landscape;

            margin: 12mm;

        }


        * {

            box-sizing: border-box;

        }


        body {

            font-family:
                Arial,
                Helvetica,
                sans-serif;

            color: #172b4d;

            background: #ffffff;

            margin: 0;

            padding: 0;

        }


        .header {

            border-bottom:
                2px solid #1677ff;

            padding-bottom: 16px;

            margin-bottom: 20px;

        }


        .brand {

            font-size: 24px;

            font-weight: 700;

            color: #1677ff;

        }


        .subtitle {

            margin-top: 5px;

            color: #58708f;

            font-size: 13px;

        }


        .meta {

            margin-top: 12px;

            font-size: 12px;

            color: #58708f;

        }


        .summary {

            display: grid;

            grid-template-columns:
                repeat(4, 1fr);

            gap: 12px;

            margin-bottom: 22px;

        }


        .card {

            border:
                1px solid #dce6f2;

            border-radius: 8px;

            padding: 14px;

        }


        .card-label {

            font-size: 11px;

            color: #58708f;

            text-transform:
                uppercase;

            margin-bottom: 6px;

        }


        .card-value {

            font-size: 24px;

            font-weight: 700;

        }


        .high {

            color: #e03131;

        }


        .medium {

            color: #f59f00;

        }


        .low {

            color: #0ca678;

        }


        h2 {

            font-size: 17px;

            margin:
                20px 0 10px;

        }


        table {

            width: 100%;

            border-collapse:
                collapse;

            font-size: 9px;

        }


        th {

            background: #eef5ff;

            color: #172b4d;

            text-align: left;

            padding: 7px;

            border:
                1px solid #dce6f2;

        }


        td {

            padding: 7px;

            border:
                1px solid #dce6f2;

            vertical-align: top;

        }


        .post-text {

            max-width: 350px;

            word-break: break-word;

        }


        .risk {

            font-weight: 700;

        }


        .footer {

            margin-top: 20px;

            padding-top: 10px;

            border-top:
                1px solid #dce6f2;

            font-size: 10px;

            color: #8a9bb2;

        }


    </style>

</head>


<body>


    <div class="header">

        <div class="brand">
            ThreadGuard AI
        </div>

        <div class="subtitle">
            Security Analysis & Threat Detection Report
        </div>

        <div class="meta">
            Report period:
            <strong>
                ${escapeHtml(dateRange)}
            </strong>
            <br>
            Generated:
            ${escapeHtml(generatedAt)}
        </div>

    </div>


    <div class="summary">

        <div class="card">

            <div class="card-label">
                Total Analyses
            </div>

            <div class="card-value">
                ${counts.total}
            </div>

        </div>


        <div class="card">

            <div class="card-label">
                High Risk
            </div>

            <div class="card-value high">
                ${counts.high}
            </div>

        </div>


        <div class="card">

            <div class="card-label">
                Medium Risk
            </div>

            <div class="card-value medium">
                ${counts.medium}
            </div>

        </div>


        <div class="card">

            <div class="card-label">
                Low Risk
            </div>

            <div class="card-value low">
                ${counts.low}
            </div>

        </div>

    </div>


    <h2>
        Analysis Records
    </h2>


    ${
        records.length
            ? `
                <table>

                    <thead>

                        <tr>

                            <th>
                                #
                            </th>

                            <th>
                                ID
                            </th>

                            <th>
                                Post Text
                            </th>

                            <th>
                                Risk Score
                            </th>

                            <th>
                                Risk Level
                            </th>

                            <th>
                                ML Prediction
                            </th>

                            <th>
                                TI Score
                            </th>

                            <th>
                                Created At
                            </th>

                        </tr>

                    </thead>

                    <tbody>

                        ${rows}

                    </tbody>

                </table>
            `
            : `
                <p>
                    No analysis records match
                    the selected filters.
                </p>
            `
    }


    <div class="footer">

        ThreadGuard AI —
        Automated security analysis report.

    </div>


</body>

</html>

        `;

    }


    function exportPDF() {

        const records =
            getReportRecords();


        if (!records.length) {

            alert(
                "There are no report records to export."
            );

            return;

        }


        const {
            from,
            to
        } =
            getSelectedDateRange();


        const reportHTML =
            generateReportHTML(
                records,
                from,
                to
            );


        const reportWindow =
            window.open(
                "",
                "_blank",
                "width=1200,height=800"
            );


        if (!reportWindow) {

            alert(
                "PDF report window was blocked. Please allow pop-ups for ThreadGuard AI."
            );

            return;

        }


        reportWindow.document.open();

        reportWindow.document.write(
            reportHTML
        );

        reportWindow.document.close();


        reportWindow.focus();


        setTimeout(
            () => {

                reportWindow.print();

            },
            500
        );

    }


    window.exportThreadGuardPDF =
        exportPDF;


    document.addEventListener(
        "DOMContentLoaded",
        () => {

            const button =
                document.getElementById(
                    "exportReportPDFNew"
                );


            if (!button) {

                return;

            }


            button.addEventListener(
                "click",
                exportPDF
            );

        }
    );


})();