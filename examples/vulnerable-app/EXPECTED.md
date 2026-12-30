# Expected Findings — `examples/vulnerable-app` (DO NOT DEPLOY)

> **WARNING:** Intentionally vulnerable polyglot test suite for FairShield. **Do not deploy.**

## Scan Summary (Observed)

- **Command:** `node dist/cli/index.js scan examples/vulnerable-app --format console`
- **Files Scanned:** `18` (`0` skipped)
- **Caught:** **53 / 53** (`10` critical, `29` high, `11` medium, `3` low)
- **Missed:** **0**
- **False Positives on `safe/` fixtures (`clean.php`, `commented.php`, `Clean.java`, `clean.sh`, `clean.js`):** **0**

---

## Planted Bugs & Expected Rule IDs

| File | Line | Bug Type | Expected Rule ID | Severity |
| :--- | :---: | :--- | :--- | :--- |
| `Dockerfile` | 2 | Vulnerable PHP 8.2.34 (PHP2Shell CVE-2026-109618/109619) | `FS-CVE-PHP-001` | `critical` |
| `Dockerfile` | 3 | Container runs as `USER root` | `FS-INF-001` | `medium` |
| `php.ini` | 2 | `allow_url_include = On` | `FS-CFG-001` | `critical` |
| `php.ini` | 3 | `display_errors = On` | `FS-CFG-002` | `medium` |
| `php.ini` | 4 | `expose_php = On` | `FS-CFG-003` | `low` |
| `php.ini` | 5 | `session.upload_progress.enabled = On` | `FS-CFG-007` | `medium` |
| `mcp_config.json` | 3 | Unrestricted `bash` MCP server | `FS-MCP-001` | `high` |
| `mcp_config.json` | 7 | Poisoned MCP tool description | `FS-MCP-003` | `critical` |
| `mcp_config.json` | 8 | Prompt-injection marker in static asset | `FS-MCP-002` | `high` |
| `vuln.php` | 3 | PHP `unserialize($_GET[...])` | `FS-PHP-001` | `critical` |
| `vuln.php` | 4 | PHP `include($_POST[...])` LFI | `FS-PHP-002` | `critical` |
| `vuln.php` | 5 | PHP `system(...)` command injection | `FS-PHP-003` | `high` |
| `vuln.php` | 6 | PHP `move_uploaded_file()` | `FS-PHP-004` | `high` |
| `vuln.php` | 7 | PHP `libxml_disable_entity_loader(false)` XXE | `FS-PHP-005` | `high` |
| `vuln.php` | 8 | PHP loose `==` type juggling | `FS-PHP-006` | `medium` |
| `vuln.php` | 9 | PHP `echo $_GET[...]` XSS | `FS-PHP-007` | `high` |
| `vuln.php` | 10 | PHP SQL concatenation | `FS-PHP-008` | `high` |
| `Vuln.java` | 7 | Java `DocumentBuilderFactory` XXE | `FS-JAVA-001` | `high` |
| `Vuln.java` | 8 | Java `ObjectInputStream` deserialization | `FS-JAVA-002` | `critical` |
| `Vuln.java` | 9 | Java `Runtime.exec()` | `FS-JAVA-003` | `high` |
| `Vuln.java` | 10 | Java Spring SpEL injection | `FS-JAVA-004` | `critical` |
| `Vuln.java` | 11 | Java SQL concatenation | `FS-INJ-001` | `high` |
| `Vuln.java` | 12 | Java weak crypto (`MD5`) | `FS-JAVA-005` | `medium` |
| `vuln.sh` | 3 | `curl \| sudo bash` | `FS-INF-002` | `critical` |
| `vuln.sh` | 4 | `chmod 777` | `FS-INF-009` | `medium` |
| `vuln.sh` | 5 | `rm -fr $WORK_DIR/` | `FS-SH-001` | `high` |
| `vuln.sh` | 6 | `eval "$UNTRUSTED_CMD"` | `FS-SH-002` | `high` |
| `vuln.sh` | 7 | Unquoted `$STATUS` in `[ ... ]` | `FS-SH-003` | `low` |
| `vuln.rb` | 2 | Ruby `Marshal.load` | `FS-RB-001` | `critical` |
| `vuln.rb` | 3 | Ruby `YAML.load_file` | `FS-RB-001` | `critical` |
| `vuln.rb` | 4 | Ruby SQL `#{...}` interpolation | `FS-RB-002` | `high` |
| `vuln.rb` | 5 | Ruby `system("ls #{...}")` | `FS-RB-003` | `high` |
| `vuln.rb` | 6 | Ruby `eval(...)` | `FS-INJ-002` | `high` |
| `vuln.go` | 5 | Go `crypto/md5` weak crypto | `FS-GO-004` | `medium` |
| `vuln.go` | 12 | Go `exec.Command("sh", "-c", ...)` | `FS-GO-001` | `high` |
| `vuln.go` | 13 | Go `unsafe.Pointer` | `FS-GO-002` | `medium` |
| `vuln.go` | 14 | Go `fmt.Sprintf` SQLi | `FS-GO-003` | `high` |
| `vuln.rs` | 5, 7 | Rust `unsafe { ... }` | `FS-RS-001` (×2) | `medium` |
| `vuln.rs` | 6 | Rust `Command::new("bash")` | `FS-RS-002` | `high` |
| `vuln.rs` | 7 | Rust `std::mem::transmute` | `FS-RS-004` | `high` |
| `vuln.rs` | 8 | Rust `.unwrap()` | `FS-RS-003` | `low` |
| `vuln.c` | 8 | C `strcpy` buffer overflow | `FS-CPP-001` | `high` |
| `vuln.c` | 9 | C `printf(input)` format string | `FS-CPP-002` | `high` |
| `vuln.c` | 10 | C `system(input)` command injection | `FS-CPP-003` | `high` |
| `vuln.js` | 2 | Hardcoded `api_key` | `FS-SEC-004` | `high` |
| `vuln.js` | 4 | JS template-literal SQLi | `FS-INJ-001` | `high` |
| `vuln.js` | 5 | JS `eval()` | `FS-INJ-002` | `high` |
| `vuln.js` | 6 | JS `.innerHTML =` XSS | `FS-INJ-004` | `medium` |
| `vuln.py` | 4 | Hardcoded `db_password` | `FS-SEC-004` | `high` |
| `vuln.py` | 7 | Python `subprocess.run(..., shell=True)` | `FS-INJ-003` | `high` |
| `vuln.py` | 8 | Python `eval()` | `FS-INJ-002` | `high` |
| `vuln.py` | 9 | Python SQL concatenation | `FS-INJ-001` | `high` |

## Safe Control Files (0 Expected Findings)
- `safe/clean.php` (`htmlspecialchars`, strict `===`) → **0 findings**
- `safe/commented.php` (multiline `/* ... */` block comment + `htmlspecialchars`) → **0 findings**
- `safe/Clean.java` (`disallow-doctype-decl`, fixed `ProcessBuilder("ls", "-la")`) → **0 findings**
- `safe/clean.sh` (`[[ "$STATUS" == "ok" ]]`, `"${WORK_DIR:?}"`) → **0 findings**
- `safe/clean.js` (parameterized `$1` query) → **0 findings**
