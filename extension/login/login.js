const SERVER = "http://localhost:5000"; // Your local OTP server

if (localStorage.getItem("auth")) {
  window.location.href = "../popup/popup.html";
}

document.addEventListener("DOMContentLoaded", () => {
  const step1 = document.getElementById("step-1");
  const step2 = document.getElementById("step-2");
  const emailInput = document.getElementById("email");
  const otpInput = document.getElementById("otp");
  const sendBtn = document.getElementById("send-otp");
  const verifyBtn = document.getElementById("verify-otp");
  const status = document.getElementById("status");

  step1.style.display = "block";
  step2.style.display = "none";

  sendBtn.onclick = async () => {
    const email = emailInput.value.trim();
    if (!email) return alert("Enter your email");

    try {
      const res = await fetch(`${SERVER}/send-otp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email }),
      });

      if (res.ok) {
        status.textContent = "OTP sent. Check your email.";
        step1.style.display = "none";
        step2.style.display = "block";
        localStorage.setItem("pendingEmail", email); // OK to store locally temporarily
      } else {
        status.textContent = "Failed to send OTP.";
      }
    } catch (err) {
      console.error(err);
      status.textContent = "Server error.";
    }
  };

  verifyBtn.onclick = async () => {
    const email = localStorage.getItem("pendingEmail");
    const otp = otpInput.value.trim();
    if (!otp) return alert("Enter OTP");

    try {
      const res = await fetch(`${SERVER}/verify-otp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, otp }),
      });

      if (res.ok) {
        chrome.storage.local.set({ auth: email }, () => {
          localStorage.removeItem("pendingEmail");
          status.textContent = "Login successful!";
          window.location.href = "../popup/popup.html";
        });
      } else {
        status.textContent = "Invalid OTP.";
      }
    } catch (err) {
      console.error(err);
      status.textContent = "Server error.";
    }
  };
});
