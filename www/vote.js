// Reacting to a post, or flagging it, without loading the page again. The buttons are an ordinary form, which is what
// happens without this script or when anything here goes wrong. With it the form is sent in the background, and the
// post's line of buttons and reactions is replaced by the one in the page the server answers with.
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

  const postId = form.elements.post_id.value;
  const body = new URLSearchParams(new FormData(form));
  body.set(button.name, button.value);
  form.querySelectorAll("button").forEach((b) => { b.disabled = true; });

  try {
    const response = await fetch(form.action, { method: "POST", body, credentials: "same-origin" });
    if (!response.ok) return fallback();
    const page = new DOMParser().parseFromString(await response.text(), "text/html");
    const fresh = page.getElementById(postId)?.closest(".post")?.querySelector(".metadata");
    const current = form.closest(".metadata");
    if (!fresh || !current) return fallback();
    current.replaceWith(document.adoptNode(fresh));
    // Each answer carries a new token for forms, and old ones run out, so the page's other forms take the new one
    const token = fresh.querySelector('input[name="csrf"]')?.value;
    if (token) document.querySelectorAll('input[name="csrf"]').forEach((input) => { input.value = token; });
    fresh.querySelector(`button[name="${button.name}"][value="${button.value}"]`)?.focus();
  } catch (error) {
    fallback();
  }
});
