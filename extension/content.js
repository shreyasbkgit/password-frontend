// 🔐 Decryption helpers (copied from popup.js — minimal addition)
async function exportKeyAsHex(key) {
  const raw = await crypto.subtle.exportKey("raw", key);
  return [...new Uint8Array(raw)].map(b => b.toString(16).padStart(2, '0')).join('');
}

async function deriveKeyFromUser(user) {
  const encoder = new TextEncoder();
  const salt = encoder.encode("static-salt");

  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(user),
    "PBKDF2",
    false,
    ["deriveKey"]
  );

  return await crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: salt,
      iterations: 100000,
      hash: "SHA-256"
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
}

async function getKey() {
  const { auth } = await chrome.storage.local.get("auth");
  if (!auth) throw new Error("User not authenticated");
  return await deriveKeyFromUser(auth);
}

async function decryptPassword(encrypted, iv) {
  const key = await getKey();
  const cipherBytes = Uint8Array.from(atob(encrypted), c => c.charCodeAt(0));
  const ivBytes = Uint8Array.from(atob(iv), c => c.charCodeAt(0));

  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: ivBytes },
    key,
    cipherBytes
  );

  return new TextDecoder().decode(decrypted);
}

// 🔽 Main logic
(async function () {
  const hostname = window.location.hostname;
  console.log("Detected site:", hostname);

  if (!hostname) return;

  const email = await new Promise((resolve) => {
    chrome.storage.local.get("auth", (result) => resolve(result.auth));
  });

  if (!email) {
    console.warn("No authenticated user found.");
    return;
  }

  const verifiedUser = email.split("@")[0];
  const apiUrl = `https://password-backend-ecru.vercel.app/api/getPassword?site=${hostname}&user=${verifiedUser}`;

  try {
    const response = await fetch(apiUrl);
    const data = await response.json();

    if (!data || !data.length || !data[0].password) {
      console.log("No password found for this site.");
      return;
    }

    // 🔐 Decrypt password
    const { password: rawPassword, username } = data[0];
    let passwordText = "(decryption error)";

    if (rawPassword && rawPassword.includes("::")) {
      const [encrypted, iv] = rawPassword.split("::");
      try {
        passwordText = await decryptPassword(encrypted, iv);
      } catch (e) {
        console.error("Decryption failed:", e);
      }
    } else {
      passwordText = rawPassword;
    }

    // UI rendering
    const bodyStyle = window.getComputedStyle(document.body);
    const bgColor = bodyStyle.backgroundColor || "#ffffff";
    const textColor = bodyStyle.color || "#000000";

    const container = document.createElement("div");
    container.style.position = "fixed";
    container.style.bottom = "20px";
    container.style.right = "20px";
    container.style.backgroundColor = bgColor;
    container.style.color = textColor;
    container.style.border = `1px solid ${textColor}`;
    container.style.padding = "10px 14px";
    container.style.zIndex = "9999";
    container.style.borderRadius = "6px";
    container.style.boxShadow = "0 0 10px rgba(0, 0, 0, 0.2)";
    container.style.fontFamily = "Arial, sans-serif";
    container.style.minWidth = "220px";

    const userText = document.createElement("div");
    userText.textContent = username ? `Username: ${username}` : "Username not saved";
    userText.style.marginBottom = "10px";
    container.appendChild(userText);

    const copyBtn = document.createElement("button");
    copyBtn.textContent = "Copy Password";
    copyBtn.style.cursor = "pointer";
    copyBtn.style.padding = "6px 10px";
    copyBtn.style.backgroundColor = textColor;
    copyBtn.style.color = bgColor;
    copyBtn.style.border = "none";
    copyBtn.style.borderRadius = "4px";
    copyBtn.style.fontWeight = "bold";

    copyBtn.onclick = () => {
      navigator.clipboard.writeText(passwordText);
      copyBtn.textContent = "Copied!";
      setTimeout(() => (copyBtn.textContent = "Copy Password"), 1500);
    };

    container.appendChild(copyBtn);
    document.body.appendChild(container);
  } catch (err) {
    console.error("Error fetching password:", err);
  }
})();
