// The forum's one script, loaded on every page.

// Where the forum is, which needn't be the top of the site: this script is served from there
const baseurl = new URL(".", document.currentScript.src).href;

// Once a form is sent its buttons are switched off, so it isn't sent again by a second press while
// the answer is on its way. They come back if the page is returned to with the back button.
document.addEventListener("submit", (event) => {
  const form = event.target;
  // A moment later: by then the form's contents (the pressed button among them) have been taken, and a script that
  // handles the form itself has said so
  setTimeout(() => {
    if (event.defaultPrevented) return;
    form.querySelectorAll('button, input[type="submit"]').forEach((button) => {
      if (!button.disabled) {
        button.disabled = true;
        button.dataset.sent = "1";
      }
    });
  }, 0);
});
window.addEventListener("pageshow", () => {
  document.querySelectorAll("[data-sent]").forEach((button) => {
    button.disabled = false;
    delete button.dataset.sent;
  });
});

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".post").forEach((post) => {
    const button = post.querySelector(".copy-post");
    const article = post.querySelector("article");
    const status = post.querySelector(".copy-status");
    if (!button || !article || !status) return;

    button.hidden = false;
    button.addEventListener("click", async () => {
      status.textContent = "";
      try {
        await navigator.clipboard.writeText(article.innerText);
        status.textContent = "Copied.";
      } catch (error) {
        console.error("Could not copy post text", error);
        status.textContent = "Could not copy text. Check clipboard permissions.";
      }
    });
  });
});

document.addEventListener("DOMContentLoaded", () => {
    // The list of threads: anywhere on a thread's row opens it
    document.querySelectorAll("ol.threads li.thread").forEach((li) => {
      li.addEventListener("click", () => { window.location.href = li.querySelector("a").href; });
    });

    // The rest is for the forms that write a post: a reply, or a new thread
    const textarea = document.getElementById("content");
    if (!textarea) return;

    // Live preview
    const preview = document.createElement("div");
    preview.id = "markdown-preview";
    preview.innerHTML = "<p>Live preview will appear here…</p>";
    textarea.parentNode.insertBefore(preview, textarea.nextSibling);

    const updatePreview = () => {
      const rawMarkdown = textarea.value;
      const rawHTML = marked.parse(rawMarkdown, { breaks: true });
      const cleanHTML = DOMPurify.sanitize(rawHTML);
      preview.innerHTML = cleanHTML;
    };

    const form = textarea.form;

    // Drafts. What is typed is kept in this browser as it is typed, one draft for each thread's reply and one for a
    // new thread, and put back when the page is opened again: after closing the tab, going back, a crash, or being
    // sent to log in. The server says when a post was accepted (data-draft-done) and its draft is then forgotten.
    // A draft is kept under the account's number, so someone else logging in on this browser isn't shown it.
    let drafts = null;
    try { drafts = window.localStorage; drafts.getItem("threadbare-draft"); } catch (error) { drafts = null; }
    if (form && form.dataset.draft && drafts) {
      const prefix = "threadbare-draft:";
      const mine = `${prefix}${form.dataset.draftUser}:`;
      const key = mine + form.dataset.draft;
      const title = form.elements.title;
      const forget = (wanted) => {
        for (let i = drafts.length - 1; i >= 0; i--) {
          const name = drafts.key(i);
          if (name && name.startsWith(prefix) && wanted(name)) drafts.removeItem(name);
        }
      };
      const save = () => {
        try {
          const draft = { content: textarea.value, title: title ? title.value : "", saved: Date.now() };
          if (draft.content.trim() === "" && draft.title.trim() === "") drafts.removeItem(key);
          else drafts.setItem(key, JSON.stringify(draft));
        } catch (error) {} // Storage full or switched off: carry on without drafts
      };
      try {
        if (form.dataset.draftDone) drafts.removeItem(mine + form.dataset.draftDone);
        forget((name) => { // Drafts not touched for 30 days
          try { return Date.now() - JSON.parse(drafts.getItem(name)).saved > 30 * 86400 * 1000; } catch (error) { return true; }
        });
        const draft = JSON.parse(drafts.getItem(key) || "null");
        // Only into an empty form: after a refused post the server has already put the text back
        if (draft && textarea.value === "" && (!title || title.value === "")) {
          textarea.value = draft.content || "";
          if (title) title.value = draft.title || "";
          updatePreview();
          const note = document.createElement("p");
          note.className = "draft-note";
          note.textContent = "Your unsent draft was restored. ";
          const discard = document.createElement("a");
          discard.href = "#";
          discard.textContent = "Discard it";
          discard.addEventListener("click", (e) => {
            e.preventDefault();
            textarea.value = "";
            if (title) title.value = "";
            drafts.removeItem(key);
            updatePreview();
            note.remove();
          });
          note.appendChild(discard);
          textarea.parentNode.insertBefore(note, textarea);
        }
      } catch (error) {}
      const saveSoon = debounce(save, 500);
      textarea.addEventListener("input", saveSoon);
      if (title) title.addEventListener("input", saveSoon);
      window.addEventListener("pagehide", save);
      // Logging out from this page forgets this account's drafts on this browser
      const logout = document.querySelector("form.logout");
      if (logout) logout.addEventListener("submit", () => {
        window.removeEventListener("pagehide", save);
        try { forget((name) => name.startsWith(mine)); } catch (error) {}
      });
    }

    // Debounced update on input
    textarea.addEventListener("input", debounce(updatePreview, 200));

    function debounce(fn, delay) {
      let timeout;
      return function (...args) {
        clearTimeout(timeout);
        timeout = setTimeout(() => fn.apply(this, args), delay);
      };
    }

    // Upload
    const uploadLink = document.getElementById("upload-link");
    uploadLink.addEventListener("click", (e) => {
      e.preventDefault();

      const input = document.createElement("input");
      input.type = "file";
      input.accept = ".jpg,.jpeg,.png,.gif,.webp,.bmp,.ico,.svg,.mp4,.pdf,.txt,.ifc,.zip,.rar,.7z,.gz,.blend,.docx,.xlsx,.odt,.ods,.odp";
      input.style.display = "none";

      input.addEventListener("change", () => {
        if (input.files[0]) uploadFile(input.files[0]);
      });

      document.body.appendChild(input);
      input.click();
      input.remove();
    });

    // Sends one file and puts its link where the cursor is. Resolves when it is done, whether or not it worked.
    function uploadFile(file) {
      const originalHTML = uploadLink.innerHTML;
      uploadLink.innerHTML = `<span class="spinner"></span> Uploading...`;
      uploadLink.style.pointerEvents = "none";
      uploadLink.style.opacity = "0.6";
      const done = () => {
        uploadLink.innerHTML = originalHTML;
        uploadLink.style.pointerEvents = "auto";
        uploadLink.style.opacity = "1";
      };

      const formData = new FormData();
      formData.append("attachment", file);
      formData.append("csrf", document.querySelector("input[name=csrf]").value);
      formData.append("useJS", "true");

      return fetch(baseurl + "upload", {
        method: "POST",
        body: formData
      })
      .then(response => response.json())
      .then(data => {
        done();
        if (data.success && data.url && data.csrf) {
          document.querySelectorAll('input[name="csrf"]').forEach(el => {
            el.value = data.csrf;
          });
          const link = data.url.match(/\.(jpe?g|png|gif|webp|bmp|ico|svg)$/i) ? `![](${data.url})` : `[${file.name}](${data.url})`;
          // On a line of its own when it lands in the middle of text, so several files don't run together
          const before = textarea.value.substring(0, textarea.selectionStart);
          insertAtCursor(textarea, (before && !before.endsWith("\n") ? "\n" : "") + link + "\n");
          textarea.dispatchEvent(new Event("input", { bubbles: true })); // the preview and the saved draft follow
        } else {
          alert(`Upload failed: ${file.name}`);
        }
      })
      .catch(err => {
        done();
        console.error(err);
        alert(`Upload failed: ${file.name}`);
      });
    }

    uploadLink.insertAdjacentText("afterend", " or drag files onto the box below");

    // Files dragged onto the box are uploaded as if picked with the link above. One at a time: each upload is
    // answered with the token the next one must send.
    const hasFiles = (e) => e.dataTransfer && Array.from(e.dataTransfer.types || []).includes("Files");
    textarea.addEventListener("dragover", (e) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = "copy";
      textarea.classList.add("dropping");
    });
    textarea.addEventListener("dragleave", () => textarea.classList.remove("dropping"));
    textarea.addEventListener("drop", (e) => {
      textarea.classList.remove("dropping");
      if (!hasFiles(e)) return;
      e.preventDefault();
      Array.from(e.dataTransfer.files).reduce((queue, file) => queue.then(() => uploadFile(file)), Promise.resolve());
    });

    function insertAtCursor(textarea, text) {
          const start = textarea.selectionStart;
          const end = textarea.selectionEnd;
          const before = textarea.value.substring(0, start);
          const after = textarea.value.substring(end);
          textarea.value = before + text + after;
          textarea.selectionStart = textarea.selectionEnd = start + text.length;
          textarea.focus();
        }


    // Mentions

  const dropdown = document.createElement("div");
  dropdown.classList.add("mention-dropdown");
  dropdown.style.display = "none";
  document.body.appendChild(dropdown);

  let suggestions = [];
  let selectedIndex = -1;
  let triggerStart = 0;

  function positionDropdown() {
    const rect = textarea.getBoundingClientRect();
    dropdown.style.top = (rect.top + window.scrollY + textarea.offsetHeight) + "px";
    dropdown.style.left = (rect.left + window.scrollX) + "px";
    dropdown.style.width = rect.width + "px";
  }

  function closeDropdown() {
    dropdown.style.display = "none";
    suggestions = [];
    selectedIndex = -1;
  }

  textarea.addEventListener("input", async () => {
    const cursorPos = textarea.selectionStart;
    const textUpToCursor = textarea.value.slice(0, cursorPos);
    const match = textUpToCursor.match(/@([\w-]{1,})$/);

    if (!match) {
      closeDropdown();
      return;
    }

    const term = match[1];
    triggerStart = cursorPos - term.length - 1;

    try {
        const match = window.location.href.slice(baseurl.length).match(/^thread\/(\d+)/);
        const threadId = match ? match[1] : null;
        let res;
        if (threadId) {
          res = await fetch(`${baseurl}mention/${threadId}/@${encodeURIComponent(term)}`);
        } else {
          res = await fetch(`${baseurl}mention/@${encodeURIComponent(term)}`);
        }
      suggestions = await res.json();

      if (suggestions.length === 0) {
        closeDropdown();
        return;
      }

      dropdown.innerHTML = '';
      suggestions.forEach((name, i) => {
        const item = document.createElement("div");
        item.textContent = name;
        if (i === 0) {
          item.classList.add("selected");
          selectedIndex = 0;
        }
        item.addEventListener("mousedown", (e) => {
          e.preventDefault(); // prevents textarea from losing focus
          completeWith(name);
        });
        dropdown.appendChild(item);
      });

      positionDropdown();
      dropdown.style.display = "block";
    } catch (err) {
      console.error("Autocomplete error", err);
      closeDropdown();
    }
  });

  function completeWith(username) {
    const before = textarea.value.slice(0, triggerStart);
    const after = textarea.value.slice(textarea.selectionStart);
    textarea.value = before + '@' + username + ' ' + after;
    const cursor = before.length + username.length + 2;
    textarea.setSelectionRange(cursor, cursor);
    textarea.focus();
    closeDropdown();
  }

  textarea.addEventListener("keydown", (e) => {
    if (dropdown.style.display === "none") return;

    if (e.key === "ArrowDown") {
      e.preventDefault();
      selectedIndex = (selectedIndex + 1) % suggestions.length;
      updateSelection();
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      selectedIndex = (selectedIndex - 1 + suggestions.length) % suggestions.length;
      updateSelection();
    } else if (e.key === "Tab" || e.key === "Enter") {
      e.preventDefault();
      if (selectedIndex >= 0 && selectedIndex < suggestions.length) {
        completeWith(suggestions[selectedIndex]);
      }
    } else if (e.key === "Escape") {
      closeDropdown();
    }
  });

  function updateSelection() {
    [...dropdown.children].forEach((el, i) => {
      el.classList.toggle("selected", i === selectedIndex);
    });
  }

  document.addEventListener("click", (e) => {
    if (!dropdown.contains(e.target) && e.target !== textarea) {
      closeDropdown();
    }
  });

  window.addEventListener("resize", closeDropdown);
});


// Reacting to a post, or flagging it, without loading the page again. The buttons are an ordinary form around the
// posts, which is what happens without this script or when anything here goes wrong. With it the form is sent in the
// background, and the post's line of buttons and reactions is replaced by the one in the page the server answers with.
document.addEventListener("submit", async (event) => {
  const form = event.target;
  const button = event.submitter;
  if (!form.classList.contains("vote-form") || !button || !window.fetch || !window.DOMParser) return;
  event.preventDefault();

  // What the form would have sent, had the script not been here
  const fallback = () => {
    const vote = document.createElement("input");
    vote.type = "hidden";
    vote.name = button.name;
    vote.value = button.value;
    form.appendChild(vote);
    form.submit();
  };

  const postId = button.value; // like or flag, with the post it is for
  const current = button.closest(".metadata");
  const body = new URLSearchParams(new FormData(form));
  body.set(button.name, button.value);
  current?.querySelectorAll("button").forEach((b) => { b.disabled = true; });

  try {
    const response = await fetch(form.action, { method: "POST", body, credentials: "same-origin" });
    if (!response.ok) return fallback();
    const page = new DOMParser().parseFromString(await response.text(), "text/html");
    const fresh = page.getElementById(postId)?.closest(".post")?.querySelector(".metadata");
    if (!fresh || !current) return fallback();
    current.replaceWith(document.adoptNode(fresh));
    // Each answer carries a new token for forms, and old ones run out, so the page's forms take the new one
    const token = page.querySelector('input[name="csrf"]')?.value;
    if (token) document.querySelectorAll('input[name="csrf"]').forEach((input) => { input.value = token; });
    fresh.querySelector(`button[name="${button.name}"]`)?.focus();
  } catch (error) {
    fallback();
  }
});
