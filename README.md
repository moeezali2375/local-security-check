# 💻 Local Security Check

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![Platform: macOS](https://img.shields.io/badge/platform-macOS-lightgrey.svg)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20external-green.svg)]()

A dedicated, high-speed local security auditor for macOS developer machines and workspaces.

---

## 🔍 What It Audits

### 1. 🛠️ Node.js & NPM Runtime Integrity
- **Multi-Version Detection:** Finds all Node.js binaries installed via NVM, Homebrew, Volta, FNM, ASDF, and system paths.
- **Binary Signature Verification:** Automatically runs Apple's Mach-O `codesign` verification (`codesign -v -d`) to detect tampered, modified, or malware-patched Node executables.
- **Script Injection Vector:** Checks `NODE_OPTIONS` (used by malware to force `--require /tmp/malicious.js` on every Node run) and `NODE_PATH`.
- **Global NPM Modules:** Scans global `node_modules` folders for malicious lifecycle hooks (`preinstall`, `postinstall`).
- **NPM Config Audit:** Inspects `~/.npmrc` for unauthorized or suspicious package registries.

### 2. 🐚 Shell Startup & Persistence
- **Alias Hijacking:** Scans `~/.zshrc`, `~/.zprofile`, `~/.bashrc`, `~/.profile` for intercepted commands (`node`, `npm`, `npx`, `git`, `sudo`, `curl`).
- **Piped Execution:** Detects base64 eval pipes and `curl | sh` commands in shell profiles.
- **LaunchAgents Audit:** Scans `~/Library/LaunchAgents/` and `/Library/LaunchAgents/` for unauthorized background daemons.

### 3. 📂 Local Developer Workspaces & Git Projects
- **Malware Droppers:** Scans for `config.bat`, `.cmd`, `.ps1`, `.vbs`, and binary droppers.
- **Build Hook Injections:** Evaluates `eslint.config.*`, `.eslintrc*`, `postcss.config.*`, `vite.config.*`, `next.config.*`, `webpack.config.*` for injected dynamic execution (`child_process`, `eval`, `base64`, reverse shells).
- **Git Hooks Audit:** Inspects `.git/hooks/*` (pre-commit, post-commit, pre-push) for unauthorized scripts.
- **Secret Leaks:** Scans for plaintext credentials in `.env`, `.pem`, `.key`, `id_rsa`.

---

## ⚡ Performance
- **Pure Python 3 Standard Library:** Zero external packages or dependencies to install.
- **Parallel Multi-Threaded Scanning:** Audits the entire system and all developer workspaces in under 2 seconds.

---

## 🚀 Quick Start

```bash
# Clone the repository
git clone https://github.com/moeezali2375/local-security-check.git
cd local-security-check

# Run the audit
./run.sh

# Or run with custom scan paths
python3 scanner.py --path ~/Developer --output ./reports
```

---

## 📊 Generated Reports
Results are saved to `reports/` (automatically git-ignored to prevent accidental credential leakage):
- `reports/LOCAL_SECURITY_REPORT.md` — Full human-readable markdown security report.
- `reports/flagged_items.csv` — CSV spreadsheet breakdown of all findings.
- `reports/findings.json` — Categorized JSON findings by severity.
- `reports/system_environment.json` — Detailed inventory of all Node binaries, Apple signatures, and global modules.

---

## 📄 License
This project is licensed under the [MIT License](LICENSE).
