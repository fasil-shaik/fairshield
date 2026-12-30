import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanPath } from '../../src/scanner/index.js';

describe('scanner/universal-polyglot (PHP, Java, Shell, Ruby, Go, Rust, C/C++, runtime CVEs, configs)', () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'fairshield-poly-'));
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('detects PHP, Java, Shell, Ruby, Go, Rust, and C/C++ vulnerabilities', async () => {
    writeFileSync(
      join(dir, 'index.php'),
      [
        '<?php',
        'unserialize($_GET["data"]);',
        'include($_POST["page"]);',
        'system("ls " . $dir);',
        'move_uploaded_file($_FILES["f"]["tmp_name"], "/uploads/a");',
        'libxml_disable_entity_loader(false);',
        'if ($_GET["tok"] == "0e123") {}',
        'echo $_GET["name"];',
        '$q = "SELECT * FROM users WHERE id=" . $id;',
      ].join('\n'),
    );

    writeFileSync(
      join(dir, 'App.java'),
      [
        'DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();',
        'ObjectInputStream ois = new ObjectInputStream(in);',
        'Runtime.getRuntime().exec(cmd);',
        'parser.parseExpression(userExpr);',
        'MessageDigest.getInstance("MD5");',
      ].join('\n'),
    );

    writeFileSync(
      join(dir, 'deploy.sh'),
      [
        '#!/bin/bash',
        'rm -rf $TARGET_DIR',
        'eval "$USER_CMD"',
        'if [ $FOO = "bar" ]; then echo ok; fi',
      ].join('\n'),
    );

    writeFileSync(
      join(dir, 'app.rb'),
      [
        'Marshal.load(data)',
        'User.where("name = \'#{params[:name]}\'")',
        'system("echo #{input}")',
      ].join('\n'),
    );

    writeFileSync(
      join(dir, 'main.go'),
      [
        'package main',
        'import "crypto/md5"',
        'func f() {',
        '  exec.Command("sh", "-c", userCmd)',
        '  p := unsafe.Pointer(&x)',
        '  q := fmt.Sprintf("SELECT * FROM users WHERE name = %s", name)',
        '}',
      ].join('\n'),
    );

    writeFileSync(
      join(dir, 'lib.rs'),
      [
        'unsafe { ptr::read(p) }',
        'Command::new("bash").arg("-c").arg(cmd);',
        'let v = res.unwrap();',
        'let x: u64 = std::mem::transmute(y);',
      ].join('\n'),
    );

    writeFileSync(
      join(dir, 'main.c'),
      [
        '#include <stdio.h>',
        'void f(char *s) {',
        '  char buf[16];',
        '  strcpy(buf, s);',
        '  printf(s);',
        '}',
      ].join('\n'),
    );

    const res = await scanPath(dir);
    const ids = new Set(res.findings.map((f) => f.ruleId));

    for (const expected of [
      'FS-PHP-001', 'FS-PHP-002', 'FS-PHP-003', 'FS-PHP-004', 'FS-PHP-005', 'FS-PHP-006', 'FS-PHP-007', 'FS-PHP-008',
      'FS-JAVA-001', 'FS-JAVA-002', 'FS-JAVA-003', 'FS-JAVA-004', 'FS-JAVA-006',
      'FS-SH-001', 'FS-SH-002', 'FS-SH-003',
      'FS-RB-001', 'FS-RB-002', 'FS-RB-003',
      'FS-GO-001', 'FS-GO-002', 'FS-GO-003', 'FS-GO-004',
      'FS-RS-001', 'FS-RS-002', 'FS-RS-003', 'FS-RS-004',
      'FS-CPP-001', 'FS-CPP-002',
    ]) {
      expect(ids.has(expected), `Missing rule ${expected}`).toBe(true);
    }
  });

  it('detects runtime CVEs (PHP2Shell, EOL Node/Java) and risky php.ini / Cargo.toml / web.xml configs', async () => {
    writeFileSync(join(dir, 'Dockerfile'), 'FROM php:8.2.34-fpm\nFROM eclipse-temurin:11\nUSER app\n');
    writeFileSync(join(dir, 'composer.json'), JSON.stringify({ require: { php: '^8.1' } }));
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ engines: { node: '>=18' } }));
    writeFileSync(join(dir, 'requirements.txt'), 'python_version < "3.9"\n');
    writeFileSync(join(dir, 'pom.xml'), '<project><properties><java.version>11</java.version></properties></project>');
    writeFileSync(join(dir, 'php.ini'), 'allow_url_include = On\ndisplay_errors = On\nexpose_php = On\nsession.upload_progress.enabled = On\n');
    writeFileSync(join(dir, 'Cargo.toml'), '[package]\nrust-version = "1.65"\n[dependencies]\nfoo = { git = "https://example.com/foo.git" }\n');
    writeFileSync(join(dir, 'web.xml'), '<web-app><cookie-config><http-only>false</http-only></cookie-config><param-value>*</param-value></web-app>');

    const res = await scanPath(dir);
    const ids = new Set(res.findings.map((f) => f.ruleId));

    expect(ids.has('FS-CVE-PHP-001')).toBe(true);
    expect(res.findings.some((f) => f.ruleId === 'FS-CVE-PHP-001' && f.file === 'Dockerfile' && f.severity === 'critical')).toBe(true);
    expect(res.findings.some((f) => f.ruleId === 'FS-CVE-PHP-001' && f.file === 'composer.json' && f.severity === 'medium')).toBe(true);
    expect(ids.has('FS-CVE-NODE-001')).toBe(true);
    expect(ids.has('FS-CVE-PY-001')).toBe(true);
    expect(ids.has('FS-CVE-JAVA-001')).toBe(true);
    expect(ids.has('FS-CVE-RUST-001')).toBe(true);
    expect(ids.has('FS-CFG-001')).toBe(true);
    expect(ids.has('FS-CFG-002')).toBe(true);
    expect(ids.has('FS-CFG-003')).toBe(true);
    expect(ids.has('FS-CFG-004')).toBe(true);
    expect(ids.has('FS-CFG-005')).toBe(true);
    expect(ids.has('FS-CFG-006')).toBe(true);
    expect(ids.has('FS-CFG-007')).toBe(true);
  });

  it('avoids false positives on patched PHP, safe Java/C/Go/Shell, and pinned Cargo', async () => {
    writeFileSync(join(dir, 'Dockerfile'), 'FROM php:8.3.36-fpm\nUSER app\n');
    writeFileSync(
      join(dir, 'clean.php'),
      '<?php\n// unserialize($_GET["x"]);\n$s = "unserialize($_GET[\'x\'])";\nif ($a === $b) { echo htmlspecialchars($_GET["x"]); }\n',
    );
    writeFileSync(
      join(dir, 'Clean.java'),
      'DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\ndbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\nnew ProcessBuilder("ls", "-la");\nparser.parseExpression("1 + 1");\n',
    );
    writeFileSync(join(dir, 'clean.c'), 'printf("%s", userInput);\n');
    writeFileSync(join(dir, 'clean.sh'), 'if [[ "$FOO" == "bar" ]]; then rm -rf "${DIR:?}"; fi\n');
    writeFileSync(join(dir, 'Cargo.toml'), '[dependencies]\nfoo = { git = "https://example.com/foo.git", tag = "v1.0.0" }\n');

    const res = await scanPath(dir);
    expect(res.findings).toHaveLength(0);
  });

  it('FS-INJ-001 detects SQL concatenation with embedded single quotes and ignores parameterized queries', async () => {
    writeFileSync(
      join(dir, 'SqlTest.java'),
      'String bad = "SELECT * FROM accounts WHERE owner=\'" + owner + "\' AND active=1";\n' +
        'String safe = "SELECT * FROM accounts WHERE owner=? AND active=1";\n',
    );
    const res = await scanPath(dir);
    const sqli = res.findings.filter((f) => f.ruleId === 'FS-INJ-001');
    expect(sqli).toHaveLength(1);
    expect(sqli[0]?.line).toBe(1);
  });

  it('reports weak Java MessageDigest (MD5/SHA-1) under CWE-328 separately from CWE-327 ciphers and ignores SHA-256', async () => {
    writeFileSync(
      join(dir, 'HashTest.java'),
      'MessageDigest h1 = MessageDigest.getInstance("SHA-1");\n' +
        'MessageDigest safe = MessageDigest.getInstance("SHA-256");\n' +
        'Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");\n',
    );
    const res = await scanPath(dir);
    const cwe328 = res.findings.filter((f) => f.cwe === 'CWE-328');
    const cwe327 = res.findings.filter((f) => f.cwe === 'CWE-327');
    expect(cwe328).toHaveLength(1);
    expect(cwe328[0]?.line).toBe(1);
    expect(cwe327).toHaveLength(1);
    expect(cwe327[0]?.line).toBe(3);
  });

  it('FS-JAVA-003 detects exec() on a Runtime variable and ignores unrelated .exec() calls', async () => {
    writeFileSync(
      join(dir, 'RuntimeVar.java'),
      'Runtime rt = Runtime.getRuntime();\n' +
        'Process proc = rt.exec(userCmd);\n',
    );
    writeFileSync(
      join(dir, 'SafeExec.java'),
      'Runner runner = new Runner();\n' +
        'runner.exec("task");\n',
    );
    const res = await scanPath(dir);
    const cmdi = res.findings.filter((f) => f.ruleId === 'FS-JAVA-003');
    expect(cmdi).toHaveLength(1);
    expect(cmdi[0]?.file).toBe('RuntimeVar.java');
    expect(cmdi[0]?.line).toBe(2);
  });
});
