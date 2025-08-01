// AES-GCM Encryption Helpers with PBKDF2 (auth-based)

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

  const key = await crypto.subtle.deriveKey(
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

  const keyHex = await exportKeyAsHex(key);
  return key;
}

async function getKey() {
  const { auth } = await chrome.storage.local.get("auth");
  const user = auth;
  if (!user) throw new Error("User not authenticated");
  return await deriveKeyFromUser(user);
}

async function encryptPassword(password) {
  const key = await getKey();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(password);

  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoded
  );

  return {
    encrypted: btoa(String.fromCharCode(...new Uint8Array(ciphertext))),
    iv: btoa(String.fromCharCode(...iv))
  };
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

function applyTheme(isDark) {
  document.body.classList.toggle("dark-mode", isDark);
  document.body.classList.toggle("light-mode", !isDark);
  localStorage.setItem("theme", isDark ? "dark" : "light");
}

function toggleTheme() {
  const isDark = document.body.classList.contains("dark-mode");
  applyTheme(!isDark);
}

function createCard(entry) {
  const card = document.createElement("div");
  card.className = "card vault-entry bg-success-subtle text-black border-0";
  card.setAttribute("data-id", entry.id);

  const cardBody = document.createElement("div");
  cardBody.className = "card-body";

  const title = document.createElement("h5");
  title.className = "card-title fw-bold";
  title.textContent = entry.site;

  const user = document.createElement("p");
  user.className = "mb-1";
  user.innerHTML = `<strong>Username:</strong> ${entry.username || "-"}`;

  const pass = document.createElement("p");
  pass.innerHTML = `<strong>Password:</strong> <span class="text-muted">Decrypting...</span>`;

  const [encrypted, iv] = (entry.password || "").split("::");
  if (encrypted && iv) {
    decryptPassword(encrypted, iv).then(decrypted => {
      pass.innerHTML = `<strong>Password:</strong> <code>${decrypted}</code>`;
    }).catch(() => {
      pass.innerHTML = `<strong>Password:</strong> <span class="text-danger">(error)</span>`;
    });
  }

  const actions = document.createElement("div");
  actions.className = "d-flex gap-2 mt-2";

  const editBtn = document.createElement("button");
  editBtn.className = "btn btn-outline-dark btn-sm";
  editBtn.textContent = "Edit";
  editBtn.onclick = () => insertEditRowBelow(entry);

  const deleteBtn = document.createElement("button");
  deleteBtn.className = "btn btn-outline-dark btn-sm";
  deleteBtn.textContent = "Delete";
  deleteBtn.onclick = async () => {
    if (confirm("Delete this entry?")) {
      await fetch("https://password-backend-ecru.vercel.app/api/deletePassword", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: entry.id }),
      });
      fetchAndRenderPasswords();
    }
  };

  actions.appendChild(editBtn);
  actions.appendChild(deleteBtn);

  cardBody.appendChild(title);
  cardBody.appendChild(user);
  cardBody.appendChild(pass);
  cardBody.appendChild(actions);

  card.appendChild(cardBody);
  return card;
}

function insertEditRowBelow(entry) {
  const card = document.querySelector(`[data-id="${entry.id}"]`);
  if (!card) return;

  const cardBody = card.querySelector(".card-body");
  cardBody.innerHTML = `
    <div class="mb-2">
      <input type="text" class="form-control mb-2" id="edit-site" value="${entry.site}">
      <input type="text" class="form-control mb-2" id="edit-username" value="${entry.username}">
      <input type="password" class="form-control mb-2" id="edit-password" placeholder="New password (leave blank)">
      <div class="d-flex gap-2">
        <button class="btn btn-sm btn-outline-success" id="submit-edit">Update</button>
        <button class="btn btn-sm btn-outline-secondary" id="cancel-edit">Cancel</button>
      </div>
    </div>
  `;

  document.getElementById("submit-edit").onclick = async () => {
    const site = document.getElementById("edit-site").value.trim();
    const username = document.getElementById("edit-username").value.trim();
    const newPassword = document.getElementById("edit-password").value.trim();

    if (!site) return alert("Site is required");

    chrome.storage.local.get("auth", async (result) => {
      const user = result.auth;
      if (!user) return alert("User not authenticated");

      let passwordToSend = entry.password;
      if (newPassword) {
        const { encrypted, iv } = await encryptPassword(newPassword);
        passwordToSend = `${encrypted}::${iv}`;
      }

      const payload = {
        id: entry.id,
        site,
        username,
        password: passwordToSend,
        user: user.split("@")[0],
      };

      const res = await fetch("https://password-backend-ecru.vercel.app/api/setPassword", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      if (res.ok) {
        fetchAndRenderPasswords();
      } else {
        alert("Failed to update");
      }
    });
  };

  document.getElementById("cancel-edit").onclick = () => {
    fetchAndRenderPasswords();
  };
}

function fetchAndRenderPasswords() {
  const vaultBody = document.getElementById("vault-body");
  if (!vaultBody) return;

  chrome.storage.local.get("auth", async (result) => {
    const user = result.auth?.split("@")[0];
    if (!user) return;

    const res = await fetch(`https://password-backend-ecru.vercel.app/api/getPassword?user=${user}`);
    const data = await res.json();

    vaultBody.innerHTML = "";

    const row = document.createElement("div");
    row.className = "row g-3";

    data.forEach(entry => {
      const col = document.createElement("div");
      col.className = "col-md-4";
      col.appendChild(createCard(entry));
      row.appendChild(col);
    });

    vaultBody.appendChild(row);
  });
}

document.addEventListener("DOMContentLoaded", () => {
  const vaultTab = document.getElementById("vault-tab");
  const manageTab = document.getElementById("manage-tab");
  const tabContents = [document.getElementById("tab-0"), document.getElementById("tab-1")];
  const usernameInput = document.getElementById("username");
  const passwordInput = document.getElementById("password");
  const siteInput = document.getElementById("site");
  const saveBtn = document.getElementById("saveBtn");
  const logoutBtn = document.getElementById("logoutBtn");
  const themeToggle = document.getElementById("themeToggle");

  function switchTab(index) {
    [vaultTab, manageTab].forEach((tab, i) => {
      tab.classList.toggle("active", i === index);
      tabContents[i].classList.toggle("d-none", i !== index);
    });
  }

  vaultTab.onclick = () => switchTab(0);
  manageTab.onclick = () => switchTab(1);
  if (themeToggle) themeToggle.onclick = toggleTheme;

  const savedTheme = localStorage.getItem("theme");
  applyTheme(savedTheme === "dark");

  saveBtn.onclick = async () => {
    const username = usernameInput.value.trim();
    const password = passwordInput.value.trim();
    const site = siteInput.value.trim();

    if (!password || !site) return alert("Site & password required");

    chrome.storage.local.get("auth", async (result) => {
      const user = result.auth;
      if (!user) return alert("User not authenticated");

      const { encrypted, iv } = await encryptPassword(password);
      const encryptedPassword = `${encrypted}::${iv}`;

      const payload = {
        username,
        password: encryptedPassword,
        site,
        user: user.split("@")[0],
      };

      const res = await fetch("https://password-backend-ecru.vercel.app/api/setPassword", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      const resultData = await res.json();
      if (res.ok) {
        alert("Password saved");
        usernameInput.value = "";
        passwordInput.value = "";
        fetchAndRenderPasswords();
        switchTab(0);
      } else {
        alert("Error: " + resultData.error);
      }
    });
  };

  logoutBtn.onclick = () => {
    chrome.storage.local.remove("auth", () => {
      window.location.href = "../login/login.html";
    });
  };

  fetchAndRenderPasswords();
});
