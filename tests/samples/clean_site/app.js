document.addEventListener("DOMContentLoaded", () => {
    let count = 0;
    const btn = document.getElementById("counter-btn");
    if (btn) {
        btn.addEventListener("click", () => {
            count += 1;
            btn.textContent = `Clicks: ${count}`;
        });
    }
    console.log("Safe application initialized cleanly.");
});

