# 🛡️ LocalHashAnalyser

**LocalHashAnalyser** is a lightweight, standalone Java desktop utility designed for Blue Team analysts, incident responders, and security enthusiasts. It performs fast, memory-safe file integrity checks, detects extension spoofing via binary header analysis (Magic Bytes), and identifies cloned files across directories.

---

## ✨ Key Features

* **Dual Cryptographic Hashing (Single-Pass):** Computes both **SHA-256** and **MD5** digests simultaneously using an 8 KB buffered stream (`InputStream`), allowing analysis of multi-gigabyte files without memory overflow (`OutOfMemoryError`).
* **Magic Byte Spoofing Detection:** Inspects the raw hexadecimal header of each file and cross-references it against its file extension to uncover disguised executables (e.g., an ELF or `.exe` binary renamed to `.pdf`).
* **Clone & Duplicate Correlation:** Automatically groups files sharing identical SHA-256 hashes to flag duplicated payloads or redundant artifacts across subdirectories.
* **Non-Blocking Responsive GUI:** Built with Java Swing and `SwingWorker` to stream live scan results into the table with an active progress bar, ensuring the interface never freezes during heavy directory scans.
* **Zero External Dependencies:** Pure Java (JDK 17+) — no Maven, Gradle, or third-party libraries required.

---

## 📸 Screenshots & Demo

### 1. Live Directory Scan & Progress
![Main GUI Scanning](assets/gui-main-scan.png)

### 2. Threat & Clone Detection (Color-Coded Alerts)
![Threat Detection Alerts](assets/gui-threat-detection.png)

---

## 📂 Project Structure

```text
LocalHashAnalyser/
├── AnalysisReport.java        # Immutable record holding per-file scan results
├── DirectoryScanner.java      # Recursive directory walker & clone correlator
├── ScannerGUI.java            # Java Swing graphical user interface
├── features/
│   ├── BodyHashFile.java      # Hash container model (SHA-256 & MD5)
│   ├── HashFile.java          # Buffered dual-hash calculation engine
│   └── MagicByteDetector.java # Binary signature verification logic
├── samples/                   # Test directory for benign and spoofed files
assets/                    # Screenshots for documentation
LICENSE
README.md
```

---

## 🚀 Getting Started

### Prerequisites
* **Java Development Kit (JDK) 17** or higher installed on your system.

### 1. Compile the Project
Open a terminal at the root of the repository and compile all source files:

```bash
javac *.java features/*.java
```

### 2. Launch the Application
Run the main GUI class:

```bash
java ScannerGUI
```

> **Linux HiDPI Note:** If the interface appears too small on high-resolution displays, `ScannerGUI` sets `-Dsun.java2d.uiScale=2` automatically, or you can override it at launch:
> ```bash
> java -Dsun.java2d.uiScale=1.5 ScannerGUI
> ```

---

## 🧪 Quick Security Test (Simulating Spoofing & Clones)

You can test the detection engine safely on Linux using the `samples/` folder:

1. **Create a spoofed PDF** (copying a native Linux binary under a `.pdf` extension):
   ```bash
   cp /bin/ls samples/urgent_invoice.pdf
   ```
2. **Create a file clone** (duplicating an existing legitimate file):
   ```bash
   cp samples/legitimate.pdf samples/hidden_copy.pdf
   ```
3. Launch `ScannerGUI`, click **Select Folder & Scan**, and select `samples/`:
   * `urgent_invoice.pdf` will be highlighted in **red** (`SPOOFED!`).
   * The duplicated files will be highlighted in **orange** (`CLONE`).