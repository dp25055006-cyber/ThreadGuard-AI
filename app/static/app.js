/* =========================================================
   ThreadGuard AI
   Main GUI Controller
   ========================================================= */


/* =========================================================
   GLOBAL STATE
   ========================================================= */

let analysisHistory = [];

let reportData = [];

let currentAnalysis = null;


/* =========================================================
   DOM HELPERS
   ========================================================= */

function getElement(id) {
    return document.getElementById(id);
}


/* =========================================================
   NAVIGATION
   ========================================================= */

document.querySelectorAll(".nav-item").forEach((item) => {

    item.addEventListener("click", () => {

        const page = item.dataset.page;

        navigateTo(page);

    });

});


document.querySelectorAll("[data-page-link]").forEach((button) => {

    button.addEventListener("click", () => {

        const page = button.dataset.pageLink;

        navigateTo(page);

    });

});


function navigateTo(page) {
    const activePage =
    document.querySelector(
        ".page.active-page"
    );

    if (
        activePage &&
        activePage.id === "page-analyzer" &&
        page !== "analyzer"
    ) {
        clearAnalyzerState();
    }

    if (
        activePage &&
        activePage.id === "page-history" &&
        page !== "history"
    ) {
        clearHistoryDetails();
    }

    if (
        activePage &&
        activePage.id === "page-reports" &&
        page !== "reports"
    ) {
        clearReportFilters();
    }

    document.querySelectorAll(".nav-item").forEach((item) => {

        item.classList.toggle(
            "active",
            item.dataset.page === page
        );

    });


    document.querySelectorAll(".page").forEach((section) => {

        section.classList.remove(
            "active-page"
        );

    });


    const target = getElement(
        `page-${page}`
    );

    if (!target) {
        return;
    }


    target.classList.add(
        "active-page"
    );


    updateTopbarContext(page);


    if (page === "dashboard") {

        loadDashboard();

    }


    if (page === "history") {
        clearHistoryDetails();
        loadHistory();

    }


    if (page === "threat-intelligence") {

        loadThreatIntelligence();

    }


    if (page === "signals") {

        loadDetectionSignals();

    }


    if (page === "reports") {
        clearReportFilters();
        loadReports();

    }


    window.scrollTo({
        top: 0,
        behavior: "smooth"
    });

}

function clearAnalyzerState() {

    if (postText) {
        postText.value = "";
    }


    if (characterCount) {
        characterCount.textContent =
            "0 / 5000";
    }


    currentAnalysis =
        null;


    if (resultSection) {
        resultSection.classList.add(
            "hidden"
        );
    }


    const progress =
        getElement(
            "analysisProgress"
        );

    if (progress) {
        progress.classList.add(
            "hidden"
        );

        progress.innerHTML =
            "";
    }


    hideError();
}

/* =========================================================
   TOPBAR
   ========================================================= */

function updateTopbarContext(page) {

    const context = getElement(
        "topbarContext"
    );

    if (!context) {
        return;
    }


    const names = {

        dashboard:
            "Security Operations",

        analyzer:
            "Threat Analysis",

        history:
            "Analysis Records",

        "threat-intelligence":
            "Threat Intelligence",

        signals:
            "Detection Signals",

        reports:
            "Security Reporting",

        settings:
            "Application Settings"

    };


    context.textContent =
        names[page] || "Security Operations";
}


/* =========================================================
   ENGINE STATUS
   ========================================================= */

async function checkEngineStatus() {

    const engineStatus =
        getElement("engineStatus");

    const engineText =
        getElement("engineStatusText");


    try {

        const response =
            await fetch("/health", {
                cache: "no-store"
            });


        if (!response.ok) {
            throw new Error(
                "Health check failed"
            );
        }


        const data =
            await response.json();


        const online =
            data.status === "running";


        if (online) {

            engineStatus.classList.remove(
                "offline"
            );

            engineText.textContent =
                "Online";

        } else {

            engineStatus.classList.add(
                "offline"
            );

            engineText.textContent =
                "Offline";
        }

    } catch (error) {

        engineStatus.classList.add(
            "offline"
        );

        engineText.textContent =
            "Offline";
    }
}


checkEngineStatus();


setInterval(
    checkEngineStatus,
    30000
);


/* =========================================================
   DASHBOARD
   ========================================================= */

async function loadDashboard() {

    try {

        const statisticsResponse =
            await fetch(
                "/api/statistics",
                {
                    cache: "no-store"
                }
            );


        if (!statisticsResponse.ok) {
            throw new Error(
                "Unable to load dashboard statistics."
            );
        }


        const statistics =
            await statisticsResponse.json();


        setText(
            "dashTotal",
            statistics.total ?? 0
        );

        setText(
            "dashHigh",
            statistics.high ?? 0
        );

        setText(
            "dashMedium",
            statistics.medium ?? 0
        );

        setText(
            "dashLow",
            statistics.low ?? 0
        );


        const historyResponse =
            await fetch(
                "/api/history?limit=100",
                {
                    cache: "no-store"
                }
            );


        if (!historyResponse.ok) {
            throw new Error(
                "Unable to load dashboard history."
            );
        }


        const data =
            await historyResponse.json();


        analysisHistory =
            data.history || [];


        renderRecentAnalyses(
            analysisHistory.slice(0, 5)
        );


        renderDashboardRiskDistribution(
            analysisHistory
        );


        renderDashboardCategories(
            analysisHistory
        );


    } catch (error) {

        console.error(
            "Dashboard loading error:",
            error
        );

        /*
         * Do NOT replace the dashboard
         * statistics with zero when a
         * temporary request fails.
         *
         * Existing values remain visible.
         */
    }
}


/* =========================================================
   DASHBOARD STATISTICS
   ========================================================= */

function updateDashboardStatistics(
    records
) {

    const total =
        records.length;

    const high =
        records.filter(
            item =>
                item.risk_level === "HIGH"
        ).length;

    const medium =
        records.filter(
            item =>
                item.risk_level === "MEDIUM"
        ).length;

    const low =
        records.filter(
            item =>
                item.risk_level === "LOW"
        ).length;


    setText(
        "dashTotal",
        total
    );

    setText(
        "dashHigh",
        high
    );

    setText(
        "dashMedium",
        medium
    );

    setText(
        "dashLow",
        low
    );
}


/* =========================================================
   RECENT ANALYSES
   ========================================================= */

function renderRecentAnalyses(
    records
) {

    const body =
        getElement(
            "recentAnalysesBody"
        );


    if (!body) {
        return;
    }


    body.innerHTML = "";


    if (!records.length) {

        body.innerHTML = `
            <tr>
                <td colspan="5">
                    <div class="empty-state">
                        No analyses available yet.
                    </div>
                </td>
            </tr>
        `;

        return;
    }


    records.forEach(
        (record, index) => {

            const row =
                document.createElement(
                    "tr"
                );


            row.className =
                "clickable-row";


            row.innerHTML = `

                <td>
                    ${index + 1}
                </td>

                <td>
                    <div class="post-preview">
                        ${escapeHtml(
                            record.post_text || ""
                        )}
                    </div>
                </td>

                <td>
                    <strong>
                        ${record.risk_score}
                    </strong>
                </td>

                <td>
                    ${createRiskBadge(
                        record.risk_level
                    )}
                </td>

                <td>
                    ${formatDate(
                        record.created_at
                    )}
                </td>

            `;


            row.addEventListener(
                "click",
                () => {

                    navigateTo(
                        "history"
                    );

                    loadHistoryDetails(
                        record.id
                    );

                }
            );


            body.appendChild(row);

        }
    );
}


/* =========================================================
   DASHBOARD RISK DISTRIBUTION
   ========================================================= */

function renderDashboardRiskDistribution(
    records
) {

    const total =
        records.length;


    const high =
        records.filter(
            item =>
                item.risk_level === "HIGH"
        ).length;

    const medium =
        records.filter(
            item =>
                item.risk_level === "MEDIUM"
        ).length;

    const low =
        records.filter(
            item =>
                item.risk_level === "LOW"
        ).length;


    setText(
        "donutTotal",
        total
    );


    const donut =
        getElement(
            "dashboardDonut"
        );


    if (donut) {

        const highDeg =
            total
                ? (high / total) * 360
                : 0;

        const mediumDeg =
            total
                ? (medium / total) * 360
                : 0;

        const mediumEnd =
            highDeg + mediumDeg;


        donut.style.background =
            `
            conic-gradient(
                #e03131 0deg ${highDeg}deg,
                #f59f00 ${highDeg}deg ${mediumEnd}deg,
                #0ca678 ${mediumEnd}deg 360deg
            )
            `;

    }


    const legend =
        getElement(
            "dashboardLegend"
        );


    if (!legend) {
        return;
    }


    legend.innerHTML = `

        ${createLegendItem(
            "High Risk",
            high,
            "#e03131"
        )}

        ${createLegendItem(
            "Medium Risk",
            medium,
            "#f59f00"
        )}

        ${createLegendItem(
            "Low Risk",
            low,
            "#0ca678"
        )}

    `;
}


/* =========================================================
   DASHBOARD CATEGORIES
   ========================================================= */

function renderDashboardCategories(
    records
) {

    const container =
        getElement(
            "dashboardCategories"
        );


    if (!container) {
        return;
    }


    const categories = {};


    records.forEach(
        (record) => {

            let category =
                record.ml_prediction ||
                "UNKNOWN";


            category =
                String(category)
                    .replaceAll("_", " ")
                    .toUpperCase();


            categories[category] =
                (categories[category] || 0) + 1;

        }
    );


    renderCategoryBars(
        container,
        categories
    );
}


/* =========================================================
   THREAT ANALYZER
   ========================================================= */

const postText =
    getElement("postText");

const characterCount =
    getElement("characterCount");

const analyzeButton =
    getElement("analyzeButton");

const resultSection =
    getElement("resultSection");

const errorMessage =
    getElement("errorMessage");


if (postText) {

    postText.addEventListener(
        "input",
        updateCharacterCount
    );

}


function updateCharacterCount() {

    if (!postText || !characterCount) {
        return;
    }


    characterCount.textContent =
        `${postText.value.length} / 5000`;
}


updateCharacterCount();

const clearAnalyzerButton =
    getElement(
        "clearAnalyzerButton"
    );


if (clearAnalyzerButton) {

    clearAnalyzerButton.addEventListener(
        "click",
        clearAnalyzerState
    );

}

if (analyzeButton) {

    analyzeButton.addEventListener(
        "click",
        analyzePost
    );

}


async function analyzePost() {

    const text =
        postText.value.trim();


    if (!text) {

        showError(
            "Please enter a Threads post before starting the analysis."
        );

        return;
    }


    hideError();


    setAnalyzingState(
        true
    );


    const progress =
        createProgressPanel();


    try {

        startAnalysisProgress(
            progress
        );


        const response =
            await fetch(
                "/api/analyze",
                {
                    method: "POST",

                    headers: {
                        "Content-Type":
                            "application/json"
                    },

                    body: JSON.stringify({
                        post_text: text
                    })
                }
            );


        if (!response.ok) {

            let message =
                "Analysis failed.";

            try {

                const errorData =
                    await response.json();

                message =
                    errorData.detail ||
                    message;

            } catch (_) {}

            throw new Error(
                message
            );
        }


        const result =
            await response.json();


        currentAnalysis =
            result;


        completeAnalysisProgress(
            progress
        );


        displayResult(
            result
        );


        loadDashboard();


    } catch (error) {

        console.error(error);

        showError(
            error.message ||
            "Unable to analyze the post."
        );

    } finally {

        setAnalyzingState(
            false
        );

    }
}


/* =========================================================
   ANALYSIS PROGRESS
   ========================================================= */

function createProgressPanel() {

    const existing =
        getElement(
            "analysisProgress"
        );


    if (!existing) {
        return null;
    }


    existing.classList.remove(
        "hidden"
    );


    existing.innerHTML = `

        <div class="progress-header">

            <span>
                Running security analysis
            </span>

            <span id="progressPercent">
                0%
            </span>

        </div>

        <div class="progress-track">

            <div
                class="progress-bar"
                id="progressBar"
            ></div>

        </div>

    `;


    return existing;
}


function startAnalysisProgress(
    panel
) {

    if (!panel) {
        return;
    }


    const bar =
        getElement(
            "progressBar"
        );

    const percent =
        getElement(
            "progressPercent"
        );


    if (!bar || !percent) {
        return;
    }


    let value = 0;


    const timer =
        setInterval(() => {

            value += Math.floor(
                Math.random() * 12
            ) + 5;


            if (value >= 90) {
                value = 90;

                clearInterval(
                    timer
                );
            }


            bar.style.width =
                `${value}%`;

            percent.textContent =
                `${value}%`;

        }, 350);


    panel.dataset.timer =
        String(timer);
}


function completeAnalysisProgress(
    panel
) {

    if (!panel) {
        return;
    }


    const timer =
        Number(
            panel.dataset.timer
        );


    if (timer) {
        clearInterval(timer);
    }


    const bar =
        getElement(
            "progressBar"
        );

    const percent =
        getElement(
            "progressPercent"
        );


    if (bar) {
        bar.style.width = "100%";
    }


    if (percent) {
        percent.textContent =
            "100%";
    }


    setTimeout(() => {

        panel.classList.add(
            "hidden"
        );

    }, 500);
}


/* =========================================================
   ANALYZING BUTTON STATE
   ========================================================= */

function setAnalyzingState(
    analyzing
) {

    if (!analyzeButton) {
        return;
    }


    if (analyzing) {

        analyzeButton.disabled =
            true;

        analyzeButton.textContent =
            "Analyzing...";

    } else {

        analyzeButton.disabled =
            false;

        analyzeButton.textContent =
            "Analyze Threat";

    }
}


/* =========================================================
   DISPLAY RESULT
   ========================================================= */

function displayResult(
    result
) {

    if (!resultSection) {
        return;
    }


    resultSection.classList.remove(
        "hidden"
    );


    const score =
        Number(
            result.risk_score || 0
        );


    const level =
        String(
            result.risk_level ||
            "LOW"
        ).toUpperCase();


    setText(
        "riskScore",
        score
    );


    setText(
        "riskLevelText",
        level
    );


    setText(
        "analyzedPost",
        result.post || ""
    );


    const badge =
        getElement(
            "riskBadge"
        );


    if (badge) {

        badge.textContent =
            level;

        badge.className =
            `risk-badge ${getRiskClass(level)}`;

    }


    updateRiskRing(
        score,
        level
    );


    createAssessmentText(
        result
    );


    displayReasons(
        result
    );


    displayRecommendation(
        result
    );


    displayDetectionSignals(
        result
    );


    setTimeout(() => {

        resultSection.scrollIntoView({
            behavior: "smooth",
            block: "start"
        });

    }, 100);
}


/* =========================================================
   RISK RING
   ========================================================= */

function updateRiskRing(
    score,
    level
) {

    const ring =
        getElement(
            "scoreRing"
        );


    if (!ring) {
        return;
    }


    const color =
        getRiskColor(level);


    let current =
        0;


    ring.style.background =
        `
        conic-gradient(
            ${color} 0deg,
            ${color} 0deg,
            #e8eef6 0deg,
            #e8eef6 360deg
        )
        `;


    const animation =
        setInterval(() => {

            current += 2;


            if (current >= score) {

                current =
                    score;

                clearInterval(
                    animation
                );

            }


            const degrees =
                current * 3.6;


            ring.style.background =
                `
                conic-gradient(
                    ${color} 0deg ${degrees}deg,
                    #e8eef6 ${degrees}deg 360deg
                )
                `;

        }, 12);
}


/* =========================================================
   ASSESSMENT TEXT
   ========================================================= */

function createAssessmentText(
    result
) {

    const element =
        getElement(
            "assessmentText"
        );


    if (!element) {
        return;
    }


    const level =
        String(
            result.risk_level ||
            "LOW"
        ).toUpperCase();


    if (level === "HIGH") {

        element.textContent =
            "High-risk security indicators were identified. Treat this content as potentially malicious and avoid interacting with suspicious links.";

        return;
    }


    if (level === "MEDIUM") {

        element.textContent =
            "Suspicious security indicators were identified. Exercise caution and verify the content before interacting with links or providing sensitive information.";

        return;
    }


    element.textContent =
        "No major security indicators were detected. Continue to use normal security precautions.";
}


/* =========================================================
   RISK REASONS
   ========================================================= */

function displayReasons(
    result
) {

    const container =
        getElement(
            "riskReasons"
        );


    if (!container) {
        return;
    }


    container.innerHTML = "";


    let reasons =
        Array.isArray(
            result.risk_reasons
        )
            ? result.risk_reasons
            : [];


    /*
       IMPORTANT:
       Reasons are taken from the actual
       analysis result. We do not generate
       the same fixed message for every
       MEDIUM/HIGH result.
    */


    if (!reasons.length) {

        reasons = [
            "No specific high-confidence security indicators were identified."
        ];

    }


    reasons.forEach(
        (reason, index) => {

            const item =
                document.createElement(
                    "div"
                );


            item.className =
                "reason-item";


            item.style.animationDelay =
                `${index * 70}ms`;


            item.innerHTML = `

                <span class="reason-icon">
                    !
                </span>

                <span>
                    ${escapeHtml(
                        reason
                    )}
                </span>

            `;


            container.appendChild(
                item
            );

        }
    );
}


/* =========================================================
   RECOMMENDATION
   ========================================================= */

function displayRecommendation(
    result
) {

    const recommendation =
        result.recommendation ||
        "Continue to use normal security precautions.";


    setText(
        "recommendation",
        recommendation
    );


    setText(
        "recommendationSummary",
        recommendation
    );
}


/* =========================================================
   DETECTION SIGNALS
   ========================================================= */

function displayDetectionSignals(
    result
) {

    const container =
        getElement(
            "detectionSignals"
        );


    if (!container) {
        return;
    }


    const textScore =
        result.text_analysis?.risk_score || 0;


    const urlResults =
        result.url_analysis || [];


    const urlScore =
        urlResults.length
            ? Math.max(
                ...urlResults.map(
                    item =>
                        Number(
                            item.risk_score || 0
                        )
                )
            )
            : 0;


    const socialScore =
        result.social_engineering_analysis
            ?.risk_score || 0;


    const mlPrediction =
        result.ml_analysis
            ?.prediction || "UNKNOWN";


    const mlConfidence =
        result.ml_analysis
            ?.confidence || 0;


    const tiScore =
        result.threat_intelligence
            ?.risk_score || 0;


    const signals = [

        {
            code: "TXT",
            name: "TEXT ANALYSIS",
            value: textScore,
            description:
                "Rule-based indicators"
        },

        {
            code: "URL",
            name: "URL ANALYSIS",
            value: urlScore,
            description:
                `${urlResults.length} URL${urlResults.length === 1 ? "" : "s"} detected`
        },

        {
            code: "SE",
            name: "SOCIAL ENGINEERING",
            value: socialScore,
            description:
                "Manipulation indicators"
        },

        {
            code: "ML",
            name: "MACHINE LEARNING",
            value: mlPrediction,
            description:
                `Confidence: ${(Number(mlConfidence) * 100).toFixed(1)}%`
        },

        {
            code: "TI",
            name: "THREAT INTEL",
            value: tiScore,
            description:
                "Intelligence risk score"
        },

        {
            code: "LINK",
            name: "URL COUNT",
            value: urlResults.length,
            description:
                "URLs analyzed"
        }

    ];


    container.innerHTML = "";


    signals.forEach(
        (signal) => {

            const card =
                document.createElement(
                    "div"
                );


            card.className =
                "signal-card";


            card.innerHTML = `

                <div class="signal-top">

                    <span class="signal-code">
                        ${signal.code}
                    </span>

                    <span class="signal-name">
                        ${signal.name}
                    </span>

                </div>


                <div class="signal-value">
                    ${escapeHtml(
                        String(
                            signal.value
                        )
                    )}
                </div>


                <div class="signal-description">
                    ${escapeHtml(
                        signal.description
                    )}
                </div>

            `;


            container.appendChild(
                card
            );

        }
    );
}


/* =========================================================
   HISTORY
   ========================================================= */

const refreshHistory =
    getElement(
        "refreshHistory"
    );


if (refreshHistory) {

    refreshHistory.addEventListener(
        "click",
        loadHistory
    );

}

function clearHistoryDetails() {

    const container =
        getElement(
            "historyDetail"
        );

    if (!container) {
        return;
    }

    container.innerHTML = "";

    container.classList.add(
        "hidden"
    );
}

async function loadHistory() {
    try {
        const response =
            await fetch(
                "/api/history?limit=100"
            );

        if (!response.ok) {
            throw new Error(
                "Unable to load analysis history."
            );
        }

        const data =
            await response.json();

        analysisHistory =
            data.history || [];

        updateHistoryStatistics(
            analysisHistory
        );

        applyHistoryFilters();

    } catch (error) {
        console.error(error);
        renderHistory([]);
    }
}

function applyHistoryFilters() {

    const riskFilter =
        getElement(
            "historyRiskFilter"
        );

    const dateFilter =
        getElement(
            "historyDateFilter"
        );

    const searchInput =
        getElement(
            "historySearch"
        );

    const selectedRisk =
        riskFilter
            ? riskFilter.value
            : "ALL";

    const selectedDate =
        dateFilter
            ? dateFilter.value
            : "";

    const searchText =
        searchInput
            ? searchInput.value
                .trim()
                .toLowerCase()
            : "";


    const filteredRecords =
        analysisHistory.filter(
            (record) => {

                const riskMatches =
                    selectedRisk === "ALL" ||
                    String(
                        record.risk_level || ""
                    ).toUpperCase() ===
                        selectedRisk;


                const recordDate =
                    record.created_at
                        ? String(
                            record.created_at
                        ).slice(0, 10)
                        : "";


                const dateMatches =
                    !selectedDate ||
                    recordDate ===
                        selectedDate;


                const postText =
                    String(
                        record.post_text || ""
                    ).toLowerCase();


                const searchMatches =
                    !searchText ||
                    postText.includes(
                        searchText
                    );


                return (
                    riskMatches &&
                    dateMatches &&
                    searchMatches
                );
            }
        );


    renderHistory(
        filteredRecords
    );
}

const applyHistoryFiltersButton =
    getElement(
        "applyHistoryFilters"
    );

if (applyHistoryFiltersButton) {

    applyHistoryFiltersButton.addEventListener(
        "click",
        applyHistoryFilters
    );
}


const clearHistoryFiltersButton =
    getElement(
        "clearHistoryFilters"
    );

if (clearHistoryFiltersButton) {

    clearHistoryFiltersButton.addEventListener(
        "click",
        () => {

            const riskFilter =
                getElement(
                    "historyRiskFilter"
                );

            const dateFilter =
                getElement(
                    "historyDateFilter"
                );

            const searchInput =
                getElement(
                    "historySearch"
                );


            if (riskFilter) {
                riskFilter.value =
                    "ALL";
            }


            if (dateFilter) {
                dateFilter.value =
                    "";
            }


            if (searchInput) {
                searchInput.value =
                    "";
            }


            renderHistory(
                analysisHistory
            );
        }
    );
}

/* =========================================================
   HISTORY STATISTICS
   ========================================================= */

function updateHistoryStatistics(
    records
) {

    const total =
        records.length;


    const high =
        records.filter(
            item =>
                item.risk_level === "HIGH"
        ).length;


    const medium =
        records.filter(
            item =>
                item.risk_level === "MEDIUM"
        ).length;


    const low =
        records.filter(
            item =>
                item.risk_level === "LOW"
        ).length;


    setText(
        "historyTotal",
        total
    );

    setText(
        "historyHigh",
        high
    );

    setText(
        "historyMedium",
        medium
    );

    setText(
        "historyLow",
        low
    );
}


/* =========================================================
   HISTORY TABLE
   ========================================================= */

function renderHistory(
    records
) {

    const body =
        getElement(
            "historyBody"
        );


    if (!body) {
        return;
    }


    body.innerHTML = "";


    if (!records.length) {

        body.innerHTML = `

            <tr>

                <td colspan="7">

                    <div class="empty-state">
                        No analysis history available.
                    </div>

                </td>

            </tr>

        `;

        return;
    }


    records.forEach(
        (record, index) => {

            const row =
                document.createElement(
                    "tr"
                );


            row.className =
                "clickable-row";


            row.innerHTML = `

                <td>
                    ${index + 1}
                </td>

                <td>

                    <div class="post-preview">
                        ${escapeHtml(
                            record.post_text || ""
                        )}
                    </div>

                </td>

                <td>
                    <strong>
                        ${record.risk_score}
                    </strong>
                </td>

                <td>
                    ${createRiskBadge(
                        record.risk_level
                    )}
                </td>

                <td>
                    ${escapeHtml(
                        record.ml_prediction ||
                        "UNKNOWN"
                    )}
                </td>

                <td>
                    ${record.ti_score ?? 0}
                </td>

                <td>
                    ${formatDate(
                        record.created_at
                    )}
                </td>
                <td>
                    <button
                        class="secondary-button history-view-button"
                        type="button"
                        data-analysis-id="${record.id}"
                    >
                        View
                    </button>
                </td>
            `;


            const viewButton =
                row.querySelector(
                    ".history-view-button"
                );

            if (viewButton) {

                viewButton.addEventListener(
                    "click",
                    (event) => {

                        event.stopPropagation();

                        loadHistoryDetails(
                            record.id
                        );
                    }
                );
            }


            body.appendChild(
                row
            );

        }
    );
}


/* =========================================================
   HISTORY DETAILS
   ========================================================= */

async function loadHistoryDetails(
    analysisId
) {

    const container =
        getElement(
            "historyDetail"
        );


    if (!container) {
        return;
    }


    try {

        const response =
            await fetch(
                `/api/history/${analysisId}`
            );


        if (!response.ok) {

            throw new Error(
                "Unable to load analysis details."
            );

        }


        const data =
            await response.json();


        container.classList.remove(
            "hidden"
        );


        container.innerHTML = `

            <div class="panel-heading">

                <div>

                    <span class="section-kicker">
                        ANALYSIS DETAILS
                    </span>

                    <h2>
                        Analysis #${data.id}
                    </h2>

                </div>

                ${createRiskBadge(
                    data.risk_level
                )}

            </div>


            <div class="detail-grid">

                <div class="detail-item">

                    <span>
                        RISK SCORE
                    </span>

                    <strong>
                        ${data.risk_score}/100
                    </strong>

                </div>


                <div class="detail-item">

                    <span>
                        ML PREDICTION
                    </span>

                    <strong>
                        ${escapeHtml(
                            data.ml_prediction ||
                            "UNKNOWN"
                        )}
                    </strong>

                </div>


                <div class="detail-item">

                    <span>
                        ML CONFIDENCE
                    </span>

                    <strong>
                        ${formatConfidence(
                            data.ml_confidence
                        )}
                    </strong>

                </div>


                <div class="detail-item">

                    <span>
                        THREAT INTEL
                    </span>

                    <strong>
                        ${data.ti_score ?? 0}
                    </strong>

                </div>


                <div class="detail-item">

                    <span>
                        ANALYZED AT
                    </span>

                    <strong>
                        ${formatDate(
                            data.created_at
                        )}
                    </strong>

                </div>

            </div>


            <div class="section-kicker">
                ORIGINAL THREAD
            </div>


            <pre class="original-thread">
${escapeHtml(
    data.post_text || ""
)}
            </pre>


            <div style="height: 15px;"></div>


            <div class="section-kicker">
                WHY THIS CONTENT IS RISKY
            </div>


            <div class="reason-list">

                ${renderReasonHtml(
                    data.risk_reasons
                )}

            </div>


            <div style="height: 15px;"></div>


            <div class="section-kicker">
                SECURITY RECOMMENDATION
            </div>


            <div class="recommendation-box">

                ${escapeHtml(
                    data.recommendation ||
                    "No recommendation available."
                )}

            </div>

        `;


        container.scrollIntoView({
            behavior: "smooth",
            block: "start"
        });


    } catch (error) {

        console.error(error);

    }
}


/* =========================================================
   THREAT INTELLIGENCE
   ========================================================= */

async function loadThreatIntelligence() {

    /*
       The current local TI data is stored
       in Python. We display the development
       indicators through the API if available.

       If the endpoint is not available yet,
       the page still remains usable.
    */


    const domainContainer =
        getElement(
            "knownDomains"
        );

    const urlContainer =
        getElement(
            "knownUrls"
        );


    if (!domainContainer ||
        !urlContainer) {

        return;
    }


    try {

        const response =
            await fetch(
                "/api/threat-intelligence"
            );


        if (!response.ok) {

            throw new Error(
                "Threat intelligence endpoint unavailable."
            );

        }


        const data =
            await response.json();


        const domains =
            data.known_bad_domains || [];


        const urls =
            data.known_bad_urls || [];


        setText(
            "tiDomainCount",
            domains.length
        );


        setText(
            "tiUrlCount",
            urls.length
        );


        renderIndicators(
            domainContainer,
            domains
        );


        renderIndicators(
            urlContainer,
            urls
        );


    } catch (error) {

        console.warn(
            "Threat intelligence data unavailable.",
            error
        );


        domainContainer.innerHTML = `

            <div class="empty-state">
                Threat intelligence endpoint is not available yet.
            </div>

        `;


        urlContainer.innerHTML = `

            <div class="empty-state">
                Threat intelligence endpoint is not available yet.
            </div>

        `;

    }
}


/* =========================================================
   DETECTION SIGNALS PAGE
   ========================================================= */

function loadDetectionSignals() {

    const container =
        getElement(
            "signalsPageGrid"
        );


    if (!container) {
        return;
    }


    const signals = [

        {
            code: "TXT",
            name: "TEXT ANALYSIS",
            description:
                "Detects suspicious security-related keywords and patterns in post content."
        },

        {
            code: "URL",
            name: "URL ANALYSIS",
            description:
                "Examines URLs for suspicious domains, impersonation, obfuscation, IP addresses and other indicators."
        },

        {
            code: "SE",
            name: "SOCIAL ENGINEERING",
            description:
                "Detects urgency, fear, authority language, credential requests, financial requests and reward patterns."
        },

        {
            code: "ML",
            name: "MACHINE LEARNING",
            description:
                "Classifies content using the trained ThreadGuard security classifier."
        },

        {
            code: "TI",
            name: "THREAT INTELLIGENCE",
            description:
                "Checks analyzed URLs against known threat indicators."
        },

        {
            code: "FUSION",
            name: "RISK FUSION",
            description:
                "Combines rule-based, machine-learning and threat-intelligence signals into the final risk assessment."
        }

    ];


    container.innerHTML = "";


    signals.forEach(
        (signal) => {

            const card =
                document.createElement(
                    "div"
                );


            card.className =
                "signal-card";


            card.innerHTML = `

                <div class="signal-top">

                    <span class="signal-code">
                        ${signal.code}
                    </span>

                    <span class="signal-name">
                        ${signal.name}
                    </span>

                </div>


                <div class="signal-description">

                    ${signal.description}

                </div>

            `;


            container.appendChild(
                card
            );

        }
    );
}


/* =========================================================
   REPORTS
   ========================================================= */

function clearReportFilters() {

    const riskFilter =
        getElement(
            "reportRiskFilter"
        );

    const searchInput =
        getElement(
            "reportSearch"
        );

    const fromInput =
        getElement(
            "reportFrom"
        );

    const toInput =
        getElement(
            "reportTo"
        );


    if (riskFilter) {
        riskFilter.value =
            "ALL";
    }


    if (searchInput) {
        searchInput.value =
            "";
    }


    if (fromInput) {
        fromInput.value =
            "";
    }


    if (toInput) {
        toInput.value =
            "";
    }
}
   
const applyReportFilters =
    getElement(
        "applyReportFilters"
    );


if (applyReportFilters) {

    applyReportFilters.addEventListener(
        "click",
        loadReports
    );

}

const clearReportFiltersButton =
    getElement(
        "clearReportFilters"
    );


if (clearReportFiltersButton) {

    clearReportFiltersButton.addEventListener(
        "click",
        () => {

            clearReportFilters();

            loadReports();
        }
    );
}

const exportReport =
    getElement(
        "exportReport"
    );

const exportReportPDF =
    getElement(
        "exportReportPDF"
    );

if (exportReportPDF) {
    exportReportPDF.addEventListener(
        "click",
        exportReportPDFDocument
    );
}

function exportReportPDFDocument() {
    if (!reportData.length) {
        alert(
            "There are no report records to export."
        );

        return;
    }

    const previousTitle =
        document.title;

    document.title =
        "ThreadGuard AI Security Report";

    window.print();

    setTimeout(
        () => {
            document.title =
                previousTitle;
        },
        1000
    );
}


if (exportReport) {

    exportReport.addEventListener(
        "click",
        exportReportCSV
    );

}


async function loadReports() {
    try {
        const response =
            await fetch(
                "/api/reports"
            );

        if (!response.ok) {
            throw new Error(
                "Unable to load report data."
            );
        }

        const data =
            await response.json();

        reportData =
            applyLocalReportFilters(
                data.reports || []
            );


        renderReportSummary(
            reportData
        );


        renderReportRiskDistribution(
            reportData
        );


        renderReportTrend(
            reportData
        );


        renderReportCategories(
            reportData
        );


    } catch (error) {

        console.error(error);

    }
}


/* =========================================================
   REPORT FILTERING
   ========================================================= */

function applyLocalReportFilters(
    records
) {

    const riskFilter =
        getElement(
            "reportRiskFilter"
        )?.value || "ALL";


    const search =
        (
            getElement(
                "reportSearch"
            )?.value || ""
        )
            .trim()
            .toLowerCase();


    const from =
        getElement(
            "reportFrom"
        )?.value || "";


    const to =
        getElement(
            "reportTo"
        )?.value || "";


    return records.filter(
        (record) => {

            if (
                riskFilter !== "ALL" &&
                record.risk_level !== riskFilter
            ) {

                return false;

            }


            if (search) {

                const text =
                    String(
                        record.post_text || ""
                    ).toLowerCase();


                if (!text.includes(search)) {
                    return false;
                }

            }


            if (from) {

                const recordDate =
                    new Date(
                        record.created_at
                    );


                const fromDate =
                    new Date(
                        `${from}T00:00:00`
                    );


                if (recordDate < fromDate) {
                    return false;
                }

            }


            if (to) {

                const recordDate =
                    new Date(
                        record.created_at
                    );


                const toDate =
                    new Date(
                        `${to}T23:59:59`
                    );


                if (recordDate > toDate) {
                    return false;
                }

            }


            return true;

        }
    );
}


/* =========================================================
   REPORT SUMMARY
   ========================================================= */

function renderReportSummary(
    records
) {

    const total =
        records.length;


    const high =
        records.filter(
            item =>
                item.risk_level === "HIGH"
        ).length;


    const medium =
        records.filter(
            item =>
                item.risk_level === "MEDIUM"
        ).length;


    const low =
        records.filter(
            item =>
                item.risk_level === "LOW"
        ).length;

        const threats =
            records.filter(
                item =>
                    item.risk_level === "HIGH" ||
                    item.risk_level === "MEDIUM"
            ).length;


        const urlPattern =
            /https?:\/\/[^\s]+|www\.[^\s]+/gi;


        const urls =
            records.reduce(
                (total, record) => {

                    const text =
                        String(
                            record.post_text || ""
                        );

                    const matches =
                        text.match(
                            urlPattern
                        );

                    return (
                        total +
                        (
                            matches
                                ? matches.length
                                : 0
                        )
                    );
                },
                0
            );

    setText(
        "reportTotal",
        total
    );

    setText(
        "reportHigh",
        high
    );

    setText(
        "reportMedium",
        medium
    );

    setText(
        "reportLow",
        low
    );
    setText(
            "reportThreats",
            threats
        );


        setText(
            "reportUrls",
            urls
        );
}


/* =========================================================
   REPORT RISK DISTRIBUTION
   ========================================================= */

function renderReportRiskDistribution(
    records
) {

    const total =
        records.length;


    const high =
        records.filter(
            item =>
                item.risk_level === "HIGH"
        ).length;


    const medium =
        records.filter(
            item =>
                item.risk_level === "MEDIUM"
        ).length;


    const low =
        records.filter(
            item =>
                item.risk_level === "LOW"
        ).length;


    setText(
        "reportDonutTotal",
        total
    );


    const donut =
        getElement(
            "reportDonut"
        );


    if (donut) {

        const highDeg =
            total
                ? (high / total) * 360
                : 0;


        const mediumDeg =
            total
                ? (medium / total) * 360
                : 0;


        const mediumEnd =
            highDeg + mediumDeg;


        donut.style.background =
            `
            conic-gradient(
                #e03131 0deg ${highDeg}deg,
                #f59f00 ${highDeg}deg ${mediumEnd}deg,
                #0ca678 ${mediumEnd}deg 360deg
            )
            `;

    }


    const legend =
        getElement(
            "reportLegend"
        );


    if (legend) {

        legend.innerHTML = `

            ${createLegendItem(
                "High Risk",
                high,
                "#e03131"
            )}

            ${createLegendItem(
                "Medium Risk",
                medium,
                "#f59f00"
            )}

            ${createLegendItem(
                "Low Risk",
                low,
                "#0ca678"
            )}

        `;

    }
}


/* =========================================================
   REPORT TREND
   ========================================================= */

function renderReportTrend(
    records
) {

    const container =
        getElement(
            "trendChart"
        );


    if (!container) {
        return;
    }


    container.innerHTML = "";


    if (!records.length) {

        container.innerHTML = `

            <div class="trend-empty">
                No analysis data available for the selected filters.
            </div>

        `;

        return;
    }


    const groups = {};


    records
        .slice()
        .reverse()
        .forEach(
            (record) => {

                const date =
                    new Date(
                        record.created_at
                    );


                const key =
                    date.toLocaleDateString(
                        undefined,
                        {
                            month: "short",
                            day: "numeric"
                        }
                    );


                groups[key] =
                    (groups[key] || 0) + 1;

            }
        );


    const values =
        Object.values(
            groups
        );


    const max =
        Math.max(
            ...values,
            1
        );


    Object.entries(
        groups
    ).forEach(
        ([label, value]) => {

            const wrap =
                document.createElement(
                    "div"
                );


            wrap.className =
                "trend-bar-wrap";


            const height =
                Math.max(
                    5,
                    (value / max) * 160
                );


            wrap.innerHTML = `

                <span class="trend-value">
                    ${value}
                </span>

                <div
                    class="trend-bar"
                    style="height: ${height}px;"
                ></div>

                <span class="trend-label">
                    ${escapeHtml(label)}
                </span>

            `;


            container.appendChild(
                wrap
            );

        }
    );
}


/* =========================================================
   REPORT CATEGORIES
   ========================================================= */

function renderReportCategories(
    records
) {

    const container =
        getElement(
            "reportCategories"
        );


    if (!container) {
        return;
    }


    const categories = {};


    records.forEach(
        (record) => {

            const category =
                String(
                    record.ml_prediction ||
                    "UNKNOWN"
                )
                    .replaceAll(
                        "_",
                        " "
                    )
                    .toUpperCase();


            categories[category] =
                (categories[category] || 0) + 1;

        }
    );


    renderCategoryBars(
        container,
        categories
    );
}


/* =========================================================
   CSV EXPORT
   ========================================================= */

function exportReportCSV() {

    if (!reportData.length) {

        alert(
            "There are no report records to export."
        );

        return;
    }


    const headers = [

        "ID",
        "Post Text",
        "Risk Score",
        "Risk Level",
        "ML Prediction",
        "ML Confidence",
        "Threat Intelligence Score",
        "Created At"

    ];


    const rows =
        reportData.map(
            (record) => [

                record.id,

                record.post_text,

                record.risk_score,

                record.risk_level,

                record.ml_prediction || "",

                record.ml_confidence ?? "",

                record.ti_score ?? "",

                record.created_at || ""

            ]
        );


    const csv = [

        headers,
        ...rows

    ]
        .map(
            row =>
                row
                    .map(
                        value =>
                            csvEscape(value)
                    )
                    .join(",")
        )
        .join("\n");


    const blob =
        new Blob(
            [csv],
            {
                type:
                    "text/csv;charset=utf-8;"
            }
        );


    const url =
        URL.createObjectURL(
            blob
        );


    const link =
        document.createElement(
            "a"
        );


    link.href =
        url;

    link.download =
        "threadguard-security-report.csv";


    document.body.appendChild(
        link
    );


    link.click();


    link.remove();


    URL.revokeObjectURL(
        url
    );
}


/* =========================================================
   GENERIC UI HELPERS
   ========================================================= */

function renderCategoryBars(
    container,
    categories
) {

    container.innerHTML = "";


    const entries =
        Object.entries(
            categories
        )
            .sort(
                (a, b) =>
                    b[1] - a[1]
            )
            .slice(0, 8);


    if (!entries.length) {

        container.innerHTML = `

            <div class="empty-state">
                No category data available yet.
            </div>

        `;

        return;
    }


    const max =
        Math.max(
            ...entries.map(
                item => item[1]
            ),
            1
        );


    entries.forEach(
        ([name, count]) => {

            const row =
                document.createElement(
                    "div"
                );


            row.className =
                "category-row";


            const width =
                (count / max) * 100;


            row.innerHTML = `

                <span class="category-name">
                    ${escapeHtml(name)}
                </span>

                <div class="category-track">

                    <div
                        class="category-fill"
                        style="width: ${width}%"
                    ></div>

                </div>

                <span class="category-count">
                    ${count}
                </span>

            `;


            container.appendChild(
                row
            );

        }
    );
}


function renderIndicators(
    container,
    values
) {

    container.innerHTML = "";


    if (!values.length) {

        container.innerHTML = `

            <div class="empty-state">
                No indicators available.
            </div>

        `;

        return;
    }


    values.forEach(
        (value) => {

            const item =
                document.createElement(
                    "div"
                );


            item.className =
                "indicator-item";


            item.textContent =
                value;


            container.appendChild(
                item
            );

        }
    );
}


function createLegendItem(
    label,
    value,
    color
) {

    return `

        <div class="legend-item">

            <span
                class="legend-dot"
                style="background:${color}"
            ></span>

            <span>
                ${label}
            </span>

            <span class="legend-value">
                ${value}
            </span>

        </div>

    `;
}


function createRiskBadge(
    level
) {

    const normalized =
        String(
            level || "LOW"
        ).toUpperCase();


    return `

        <span class="risk-badge ${getRiskClass(
            normalized
        )}">
            ${escapeHtml(
                normalized
            )}
        </span>

    `;
}


function getRiskClass(
    level
) {

    if (level === "HIGH") {
        return "risk-high";
    }


    if (level === "MEDIUM") {
        return "risk-medium";
    }


    return "risk-low";
}


function getRiskColor(
    level
) {

    if (level === "HIGH") {
        return "#e03131";
    }


    if (level === "MEDIUM") {
        return "#f59f00";
    }


    return "#0ca678";
}


function renderReasonHtml(
    reasons
) {

    if (!Array.isArray(reasons) ||
        !reasons.length) {

        return `

            <div class="reason-item">

                <span class="reason-icon">
                    ✓
                </span>

                <span>
                    No specific security indicators were recorded.
                </span>

            </div>

        `;
    }


    return reasons
        .map(
            (reason) => `

                <div class="reason-item">

                    <span class="reason-icon">
                        !
                    </span>

                    <span>
                        ${escapeHtml(
                            reason
                        )}
                    </span>

                </div>

            `
        )
        .join("");
}


function formatConfidence(
    value
) {

    if (
        value === null ||
        value === undefined ||
        value === ""
    ) {

        return "N/A";

    }


    return `${(
        Number(value) * 100
    ).toFixed(1)}%`;
}


function formatDate(
    value
) {

    if (!value) {
        return "Unknown";
    }


    const date =
        new Date(value);


    if (
        Number.isNaN(
            date.getTime()
        )
    ) {

        return value;

    }


    return date.toLocaleString(
        undefined,
        {
            dateStyle: "medium",
            timeStyle: "short"
        }
    );
}


function setText(
    id,
    value
) {

    const element =
        getElement(id);


    if (element) {
        element.textContent =
            value;
    }
}


function showError(
    message
) {

    if (!errorMessage) {
        return;
    }


    errorMessage.textContent =
        message;


    errorMessage.classList.remove(
        "hidden"
    );
}


function hideError() {

    if (!errorMessage) {
        return;
    }


    errorMessage.textContent =
        "";


    errorMessage.classList.add(
        "hidden"
    );
}


/* =========================================================
   SECURITY / HTML HELPERS
   ========================================================= */

function escapeHtml(
    value
) {

    return String(
        value ?? ""
    )
        .replaceAll(
            "&",
            "&amp;"
        )
        .replaceAll(
            "<",
            "&lt;"
        )
        .replaceAll(
            ">",
            "&gt;"
        )
        .replaceAll(
            '"',
            "&quot;"
        )
        .replaceAll(
            "'",
            "&#039;"
        );
}


function csvEscape(
    value
) {

    const stringValue =
        String(
            value ?? ""
        );


    return `"${stringValue.replaceAll(
        '"',
        '""'
    )}"`;
}


/* =========================================================
   KEYBOARD SHORTCUT
   ========================================================= */

if (postText) {

    postText.addEventListener(
        "keydown",
        (event) => {

            if (
                event.ctrlKey &&
                event.key === "Enter"
            ) {

                event.preventDefault();

                analyzePost();

            }

        }
    );

}


/* =========================================================
   INITIAL PAGE LOAD
   ========================================================= */

document.addEventListener(
    "DOMContentLoaded",
    () => {

        navigateTo(
            "dashboard"
        );

    }
);
