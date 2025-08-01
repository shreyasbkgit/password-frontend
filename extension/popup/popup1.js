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

document.addEventListener("DOMContentLoaded", () => {
  const vaultTab = document.getElementById("vault-tab");
  const manageTab = document.getElementById("manage-tab");
  const tabContents = [document.getElementById("tab-0"), document.getElementById("tab-1")];
  const output = document.getElementById("vault-body");
  const usernameInput = document.getElementById("username");
  const passwordInput = document.getElementById("password");
  const saveBtn = document.getElementById("saveBtn");
  const logoutBtn = document.getElementById("logoutBtn");

  function switchTab(index) {
    [vaultTab, manageTab].forEach((tab, i) => {
      tab.classList.toggle("active", i === index);
      tabContents[i].classList.toggle("active", i === index);
    });
  }

  vaultTab.onclick = () => switchTab(0);
  manageTab.onclick = () => switchTab(1);

  function createRow(entry) {
    const row = document.createElement("tr");

    const siteCell = document.createElement("td");
    siteCell.textContent = entry.site;
    row.appendChild(siteCell);

    const userCell = document.createElement("td");
    userCell.textContent = entry.username || "-";
    row.appendChild(userCell);

    const passCell = document.createElement("td");
    let [encryptedPart, iv] = (entry.password || "").split("::");
    if (encryptedPart && iv) {
      decryptPassword(encryptedPart, iv)
        .then(decrypted => {
          passCell.textContent = decrypted;
        })
        .catch(() => {
          passCell.textContent = "(decryption error)";
        });
    } else {
      passCell.textContent = entry.password;
    }
    row.appendChild(passCell);

    const actionCell = document.createElement("td");

    const editBtn = document.createElement("button");
    editBtn.textContent = "Edit";
    editBtn.className = "action-btn edit-btn";
    editBtn.onclick = () => {
      insertEditRowBelow(entry, row);
    };
    actionCell.appendChild(editBtn);

    const delBtn = document.createElement("button");
    delBtn.textContent = "Delete";
    delBtn.className = "action-btn delete-btn";
    delBtn.onclick = async () => {
      if (confirm("Delete this entry?")) {
        await fetch("https://password-backend-ecru.vercel.app/api/deletePassword", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ id: entry.id }),
        });
        fetchAndRenderPasswords();
      }
    };
    actionCell.appendChild(delBtn);

    row.appendChild(actionCell);
    return row;
  }

  function insertEditRowBelow(entry, originalRow) {
    const oldForm = document.getElementById("inline-edit-row");
    if (oldForm) oldForm.remove();

    const formRow = document.createElement("tr");
    formRow.id = "inline-edit-row";

    const td = document.createElement("td");
    td.colSpan = 4;
    td.innerHTML = 
      <div style="display: flex; flex-wrap: wrap; gap: 8px;">
        <input type="text" id="edit-site" value="${entry.site}" placeholder="Site" style="flex: 1;">
        <input type="text" id="edit-username" value="${entry.username}" placeholder="Username" style="flex: 1;">
        <input type="password" id="edit-password" value="" placeholder="New Password (leave blank to keep same)" style="flex: 1;">
        <button id="submit-edit" class="edit-btn">Update</button>
      </div>
    ;
    formRow.appendChild(td);
    originalRow.parentNode.insertBefore(formRow, originalRow.nextSibling);

    document.getElementById("submit-edit").onclick = async () => {
      const updatedSite = document.getElementById("edit-site").value.trim();
      const updatedUsername = document.getElementById("edit-username").value.trim();
      const updatedPassword = document.getElementById("edit-password").value.trim();

      if (!updatedSite) return alert("Site required");

      chrome.storage.local.get("auth", async (result) => {
        const user = result.auth;
        if (!user) return alert("User not authenticated");

        let passwordToSend = entry.password;
        if (updatedPassword) {
          const { encrypted, iv } = await encryptPassword(updatedPassword);
          passwordToSend = ${encrypted}::${iv};
        }

        const payload = {
          id: entry.id,
          site: updatedSite,
          username: updatedUsername,
          password: passwordToSend,
          user: user.split("@")[0], // Keep backend API same
        };

        const res = await fetch("https://password-backend-ecru.vercel.app/api/setPassword", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });

        const resultData = await res.json();
        if (res.ok) {
          fetchAndRenderPasswords();
        } else {
          alert("Error: " + resultData.error);
        }
      });
    };
  }

  async function fetchAndRenderPasswords() {
    chrome.storage.local.get("auth", async (result) => {
      const user = result.auth?.split("@")[0];
      if (!user) return;

      const res = await fetch(https://password-backend-ecru.vercel.app/api/getPassword?user=${user});
      const data = await res.json();

      output.innerHTML = "";

      data.forEach(entry => {
        output.appendChild(createRow(entry));
      });
    });
  }

  saveBtn.onclick = async () => {
    const username = usernameInput.value.trim();
    const password = passwordInput.value.trim();
    const site = document.getElementById("site").value.trim();

    if (!password || !site) return alert("Site & password required");

    chrome.storage.local.get("auth", async (result) => {
      const user = result.auth;
      if (!user) return alert("User not authenticated");

      const { encrypted, iv } = await encryptPassword(password);
      const encryptedPassword = ${encrypted}::${iv};

      const payload = {
        username,
        password: encryptedPassword,
        site,
        user: user.split("@")[0], // Keep backend logic consistent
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