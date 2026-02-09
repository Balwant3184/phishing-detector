document.getElementById("scanBtn").addEventListener("click", () => {
    const url = document.getElementById("urlInput").value.trim();

    if (!url) {
        alert("Please enter a URL");
        return;
    }

    const loading = document.getElementById("loading");
    const result = document.getElementById("result");
    const statusText = document.getElementById("statusText");
    const reasonText = document.getElementById("reasonText");

    result.classList.add("hidden");
    loading.classList.remove("hidden");

    // SCAN TIME LOGIC
    let scanTime = 1200; // base time

    if (url.length > 60) scanTime += 800;
    if (url.includes("@")) scanTime += 700;
    if ((url.match(/\//g) || []).length > 5) scanTime += 700;
    if (url.match(/\d+\.\d+\.\d+\.\d+/)) scanTime += 1000;
    if (url.toLowerCase().includes("login") || url.toLowerCase().includes("verify"))
        scanTime += 600;

    // DELAYED SCAN 
    setTimeout(() => {
        fetch("/scan", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url })
        })
        .then(res => res.json())
        .then(data => {
            loading.classList.add("hidden");
            result.classList.remove("hidden");

            
            statusText.className = "status";
            result.className = "result";

            if (data.status === "SECURE") {
                statusText.innerText = "SECURE";
                statusText.classList.add("secure");
                result.classList.add("result-secure");

                reasonText.innerText = "This URL appears to be secure because it follows a normal structure, uses HTTPS, and does not show common phishing indicators.";
            } else {
                statusText.innerText = "PHISHING";
                statusText.classList.add("phishing");
                result.classList.add("result-phishing");

                reasonText.innerText = "This URL is detected as phishing due to suspicious patterns, misleading keywords, or abnormal URL structure commonly used in phishing attacks.";
            }
        })
        .catch(() => {
            loading.classList.add("hidden");
            alert("Error while scanning the URL");
        });

    }, scanTime);
});
