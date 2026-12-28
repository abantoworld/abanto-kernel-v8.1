// ABANTO-OS JavaScript Desktop App Example (`ajs.aep` — Zero-Heap #![no_std] Runtime)
// Package with:
//   python3 tools/abanto_js_pack.py --runtime ajs.aep --script hello_desktop_app.js --name hello_js --out hello_js.aep

const APP_TITLE = "Hello Abanto JS Desktop";
const NOTE_URI = "abanto://users/appdata/hello_js/note.txt";

Abanto.ui.panel(24, 24, 420, 220, 0xFF0F172A, 0xFF38BDF8);
Abanto.ui.text(44, 46, 0xFFF8FAFC, 1, "Hello Abanto JS Desktop");
Abanto.ui.text(44, 72, 0xFF94A3B8, 1, "Powered by ajs.aep (SYS_MMAP + AsutraRing)");
Abanto.ui.button(44, 120, 150, 34, "Write Note", "onWriteNote");
Abanto.ui.button(210, 120, 150, 34, "Read Note", "onReadNote");
Abanto.sys.log("[hello_js] Desktop app rendered.");

function onWriteNote() {
    Abanto.fs.write("abanto://users/appdata/hello_js/note.txt", "Saved from Abanto JS!");
    Abanto.sys.log("[hello_js] Wrote note to AbantoFS.");
}

function onReadNote() {
    Abanto.fs.read("abanto://users/appdata/hello_js/note.txt");
    Abanto.sys.log("[hello_js] Requested note read from AbantoFS.");
}
