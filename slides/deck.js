(() => {
  const slides = Array.from(document.querySelectorAll(".slide"));
  const counterEl = document.getElementById("slide-counter");
  const progressEl = document.getElementById("progress-fill");
  const prevBtn = document.getElementById("btn-prev");
  const nextBtn = document.getElementById("btn-next");
  const overviewBtn = document.getElementById("btn-overview");
  const notesBtn = document.getElementById("btn-notes");
  const notesDrawer = document.getElementById("notes-drawer");
  const notesText = document.getElementById("notes-text");

  let current = 0;

  function readHashIndex() {
    const match = window.location.hash.match(/^#slide-(\d+)$/);
    if (!match) return 0;
    const idx = Number(match[1]) - 1;
    return Number.isInteger(idx) && idx >= 0 && idx < slides.length ? idx : 0;
  }

  function render(index, updateHash = true) {
    current = Math.max(0, Math.min(slides.length - 1, index));
    slides.forEach((slide, i) => {
      slide.classList.toggle("active", i === current);
    });
    counterEl.textContent = `${String(current + 1).padStart(2, "0")} / ${String(slides.length).padStart(2, "0")}`;
    progressEl.style.width = `${((current + 1) / slides.length) * 100}%`;
    notesText.textContent =
      slides[current].dataset.notes || "No presenter notes for this slide.";
    if (updateHash) {
      history.replaceState(null, "", `#slide-${current + 1}`);
    }
  }

  function toggleOverview(force) {
    const active =
      typeof force === "boolean"
        ? document.body.classList.toggle("overview", force)
        : document.body.classList.toggle("overview");
    overviewBtn.textContent = active ? "Exit Grid (G)" : "Grid (G)";
  }

  function toggleNotes() {
    const open = notesDrawer.classList.toggle("open");
    notesBtn.textContent = open ? "Hide Notes (N)" : "Notes (N)";
  }

  prevBtn.addEventListener("click", () => render(current - 1));
  nextBtn.addEventListener("click", () => render(current + 1));
  overviewBtn.addEventListener("click", () => toggleOverview());
  notesBtn.addEventListener("click", () => toggleNotes());

  slides.forEach((slide, index) => {
    slide.addEventListener("click", () => {
      if (document.body.classList.contains("overview")) {
        toggleOverview(false);
        render(index);
      }
    });
  });

  document.addEventListener("keydown", (event) => {
    if (event.metaKey || event.ctrlKey || event.altKey) return;
    switch (event.key) {
      case "ArrowRight":
      case "PageDown":
      case " ":
      case "l":
        if (!document.body.classList.contains("overview")) {
          event.preventDefault();
          render(current + 1);
        }
        break;
      case "ArrowLeft":
      case "PageUp":
      case "h":
        if (!document.body.classList.contains("overview")) {
          event.preventDefault();
          render(current - 1);
        }
        break;
      case "Home":
        event.preventDefault();
        render(0);
        break;
      case "End":
        event.preventDefault();
        render(slides.length - 1);
        break;
      case "g":
      case "G":
        event.preventDefault();
        toggleOverview();
        break;
      case "n":
      case "N":
        event.preventDefault();
        toggleNotes();
        break;
      case "Escape":
        if (document.body.classList.contains("overview")) {
          toggleOverview(false);
        } else if (notesDrawer.classList.contains("open")) {
          toggleNotes();
        }
        break;
    }
  });

  window.addEventListener("hashchange", () => render(readHashIndex(), false));
  render(readHashIndex(), false);
})();
