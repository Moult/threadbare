// On every page. Once a form is sent its buttons are switched off, so it isn't sent again by a second press while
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
